// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// The leave an answer with much stored data needs (ADR-0932, ADR-0937, security audit M-08): it counts for the memory
// all such answers may take, and one user has at most two of them in progress, so that a peer that reads slowly does
// not keep the data of others from them.

#include "../support/RequireValue.hpp"
#include "merovingian/canonicaljson/SerializedJson.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/core/ParseMemoryGate.hpp"
#include "merovingian/core/ParseMemoryPermit.hpp"
#include "merovingian/homeserver/AnswerCost.hpp"
#include "merovingian/homeserver/AnswerMemory.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>

namespace
{

namespace hs = merovingian::homeserver;
using merovingian::core::ParseMemoryGate;

[[nodiscard]] auto cost_of(std::uint64_t text_bytes) -> hs::AnswerCost
{
    auto cost = hs::AnswerCost{};
    cost.add_copied(std::string(static_cast<std::size_t>(text_bytes), 'x'), {});
    return cost;
}

} // namespace

SCENARIO("one user has a limited number of costly answers in progress", "[homeserver][answer-memory][adr-0937]")
{
    GIVEN("a user with two answers of 10 MiB that are not written yet")
    {
        constexpr auto large = std::uint64_t{10U} * 1024U * 1024U;
        REQUIRE(ParseMemoryGate::for_answers().held_bytes() == 0U);
        auto first = hs::acquire_answer_memory("@alice:example.org", cost_of(large));
        auto const second = hs::acquire_answer_memory("@alice:example.org", cost_of(large));
        REQUIRE(first != nullptr);
        REQUIRE(second != nullptr);
        auto const held = ParseMemoryGate::for_answers().held_bytes();

        WHEN("the user asks for a third")
        {
            auto const third = hs::acquire_answer_memory("@alice:example.org", cost_of(large));

            THEN("it is refused and holds nothing, and a small answer and another user's large one are not")
            {
                REQUIRE(third == nullptr);
                REQUIRE(ParseMemoryGate::for_answers().held_bytes() == held);
                REQUIRE(hs::acquire_answer_memory("@alice:example.org", cost_of(1'000U)) != nullptr);
                REQUIRE(hs::acquire_answer_memory("@bob:example.org", cost_of(large)) != nullptr);
            }
        }
        WHEN("the first is written")
        {
            first.reset();

            THEN("there is room for another")
            {
                REQUIRE(ParseMemoryGate::for_answers().held_bytes() == held / 2U);
                REQUIRE(hs::acquire_answer_memory("@alice:example.org", cost_of(large)) != nullptr);
            }
        }
    }
}

SCENARIO("one user has one large answer in progress and room for an ordinary one",
         "[homeserver][answer-memory][security][adr-0937]")
{
    GIVEN("a user whose backup of 30 MB is being read")
    {
        constexpr auto backup = std::uint64_t{30'000'000U};
        auto reading = hs::acquire_answer_memory("@alice:example.org", cost_of(backup));
        REQUIRE(reading != nullptr);
        REQUIRE(reading->held_bytes() > hs::large_answer_cost);
        // The place is that of a large answer until it is written, whatever is left of its memory.
        hs::keep_memory_of_body(reading, std::string(1'000'000U, 'x'));

        WHEN("the user asks for it again, for a smaller one, and for it once more when the first is written")
        {
            auto const again = hs::acquire_answer_memory("@alice:example.org", cost_of(backup));
            auto const smaller = hs::acquire_answer_memory("@alice:example.org", cost_of(2'000'000U));
            reading.reset();
            auto const later = hs::acquire_answer_memory("@alice:example.org", cost_of(backup));

            THEN("only a second large one at the same time is refused")
            {
                REQUIRE(again == nullptr);
                REQUIRE(smaller != nullptr);
                REQUIRE(later != nullptr);
            }
        }
    }
}

SCENARIO("an answer holds the memory of its body once nothing else of it is left",
         "[homeserver][answer-memory][security][adr-0937]")
{
    GIVEN("a user with a backup of 80 MB, whose answer takes more than half of the budget")
    {
        auto& gate = ParseMemoryGate::for_answers();
        auto const large = hs::acquire_answer_memory("@mallory:example.org", cost_of(80'000'000U));
        REQUIRE(large != nullptr);
        REQUIRE(gate.held_bytes() >= 3U * 80'000'000U);

        WHEN("the body of the answer is made and read slowly, and another user asks for one as large")
        {
            auto body = std::string{};
            body.resize(80'000'000U, 'x');
            auto const before = hs::acquire_answer_memory("@alice:example.org", cost_of(80'000'000U));
            hs::keep_memory_of_body(large, body);
            auto const held = gate.held_bytes();
            auto const after = hs::acquire_answer_memory("@alice:example.org", cost_of(80'000'000U));

            THEN("it holds no more than the body, and the other answer fits beside it only then")
            {
                REQUIRE(before == nullptr);
                REQUIRE(held == body.size());
                REQUIRE(after != nullptr);
            }
        }
        WHEN("the body is larger than the permit")
        {
            auto const small = hs::acquire_answer_memory("@bob:example.org", cost_of(1U));
            REQUIRE(small != nullptr);
            hs::keep_memory_of_body(small, std::string(1000U, 'x'));

            THEN("nothing more is taken")
            {
                REQUIRE(small->held_bytes() == 0U);
            }
        }
    }
}

SCENARIO("an answer with a large backup and all other answers never take each other's memory",
         "[homeserver][answer-memory][security][adr-0932]")
{
    GIVEN("a backup of 164 MB and answers of 3 MB")
    {
        constexpr auto backup = std::uint64_t{164'000'000U};
        constexpr auto small = std::uint64_t{3'000'000U};
        REQUIRE(cost_of(backup).bytes() > merovingian::core::max_shared_answer_cost);
        REQUIRE(ParseMemoryGate::for_answers().held_bytes() == 0U);
        REQUIRE(ParseMemoryGate::for_large_answers().held_bytes() == 0U);

        WHEN("somebody reads a small answer and others ask for the backup, for one more backup and for a small answer")
        {
            auto const slow = hs::acquire_answer_memory("@mallory:example.org", cost_of(small));
            auto large = hs::acquire_answer_memory("@alice:example.org", cost_of(backup));
            auto const second_large = hs::acquire_answer_memory("@bob:example.org", cost_of(backup));
            auto const other = hs::acquire_answer_memory("@carol:example.org", cost_of(small));
            auto const shared_bytes = ParseMemoryGate::for_answers().held_bytes();
            large.reset();
            auto const later_large = hs::acquire_answer_memory("@bob:example.org", cost_of(backup));

            THEN("only the second backup has to wait, for the first")
            {
                REQUIRE(slow != nullptr);
                REQUIRE(other != nullptr);
                REQUIRE(second_large == nullptr);
                REQUIRE(later_large != nullptr);
                REQUIRE(shared_bytes == 2U * cost_of(small).bytes());
            }
        }
        WHEN("the largest answer that the limits of a user allow is asked for beside a slow reader of a small one")
        {
            // 256 MiB of sessions, and the sixteenth that better copies of them may take (ADR-0931).
            auto cost = cost_of(std::uint64_t{272U} * 1024U * 1024U);
            for (auto row = 0; row < 500'000; ++row)
            {
                cost.add_copied({}, {});
            }
            auto const slow = hs::acquire_answer_memory("@mallory:example.org", cost_of(small));
            auto const largest = hs::acquire_answer_memory("@alice:example.org", cost);

            THEN("it is admitted, and costs what the table of ADR-0932 says")
            {
                REQUIRE(slow != nullptr);
                REQUIRE(largest != nullptr);
                REQUIRE(cost.bytes() / (std::uint64_t{1024U} * 1024U) == 999U);
            }
        }
    }
}

SCENARIO("an answer is counted with its names as the JSON writes them",
         "[homeserver][answer-memory][security][adr-0932]")
{
    GIVEN("rows whose IDs are control characters, quotation marks and backslashes")
    {
        auto const session_id = std::string(255U, '\x01');
        auto const room_id = std::string{"!\"\\\n"} + std::string(40U, '\x1f');
        auto const json = std::string{R"({"a":"\u0001"})"};

        WHEN("an answer with 1000 of them is counted and made")
        {
            auto cost = hs::AnswerCost{};
            auto members = merovingian::canonicaljson::Object{};
            for (auto index = 0; index < 1000; ++index)
            {
                auto const name = session_id + std::to_string(index);
                cost.add_copied(json, {room_id, name});
                members.push_back(merovingian::canonicaljson::make_member(
                    name, merovingian::canonicaljson::Value{merovingian::tests::require_value(
                              merovingian::canonicaljson::SerializedJson::from_text(json))}));
            }
            auto const body =
                merovingian::canonicaljson::serialize_response(merovingian::canonicaljson::Value{std::move(members)});

            THEN("the body is no larger than expected, and the permit is for three times that")
            {
                REQUIRE(body.output.size() > 1000U * 6U * 255U);
                REQUIRE(cost.body_bytes() >= body.output.size());
                REQUIRE(cost.bytes() >= 3U * body.output.size());
                REQUIRE(merovingian::canonicaljson::json_string_bytes(room_id) == 1U + 2U + 2U + 6U + (40U * 6U));
            }
        }
        WHEN("rows that hold next to nothing are counted")
        {
            auto cost = hs::AnswerCost{};
            for (auto index = 0; index < 1000; ++index)
            {
                cost.add_copied("{}", {"!r", "s"});
            }

            THEN("the bookkeeping of each is counted")
            {
                REQUIRE(cost.bytes() >= 1000U * 384U);
            }
        }
    }
}

SCENARIO("an answer that asked for no memory has none to give back", "[homeserver][answer-memory][adr-0937]")
{
    GIVEN("no permit")
    {
        WHEN("its body is made")
        {
            hs::keep_memory_of_body({}, std::string(1000U, 'x'));

            THEN("nothing is held")
            {
                REQUIRE(ParseMemoryGate::for_answers().held_bytes() == 0U);
            }
        }
    }
}

SCENARIO("a refused answer says when to ask again", "[homeserver][answer-memory][adr-0937]")
{
    GIVEN("the answer of a request that found no memory")
    {
        WHEN("it is made")
        {
            auto const refusal = hs::answer_memory_refusal();

            // Spec: Matrix v1.19 Client-Server API, "Rate limiting": 429 M_LIMIT_EXCEEDED with a Retry-After header.
            THEN("it is a 429 with the header and the older member of the body")
            {
                REQUIRE(refusal.status == 429U);
                REQUIRE(refusal.body.find("M_LIMIT_EXCEEDED") != std::string::npos);
                REQUIRE(refusal.body.find(R"("retry_after_ms":2000)") != std::string::npos);
                REQUIRE(refusal.headers.size() == 1U);
                REQUIRE(refusal.headers.front().first == "Retry-After");
                REQUIRE(refusal.headers.front().second == "2");
            }
        }
    }
}
