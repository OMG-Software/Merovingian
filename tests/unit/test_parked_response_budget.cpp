// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// ADR-0970: what the responses that wait for their clients may hold together, and who loses a place when it is full.

#include "../support/RequireValue.hpp"
#include "merovingian/core/FileDescriptor.hpp"
#include "merovingian/homeserver/ParkedResponseBudget.hpp"

#include <catch2/catch_test_macros.hpp>
#include <sys/socket.h>

#include <array>
#include <utility>

namespace
{

using merovingian::core::FileDescriptor;
using merovingian::homeserver::ParkedResponseBudget;

// A connection the budget may shut down, and its client's end.
struct Pair final
{
    FileDescriptor server{};
    FileDescriptor client{};
};

[[nodiscard]] auto make_pair() -> Pair
{
    auto fds = std::array<int, 2U>{-1, -1};
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds.data()) == 0);
    return {FileDescriptor{fds[0]}, FileDescriptor{fds[1]}};
}

[[nodiscard]] auto was_shut_down(Pair const& pair) -> bool
{
    auto byte = char{};
    return ::recv(pair.client.get(), &byte, 1U, MSG_DONTWAIT) == 0;
}

} // namespace

SCENARIO("A place in the budget is held until its owner gives it back", "[homeserver][http][adr-0970]")
{
    GIVEN("a budget of 100 with one place of 60 taken")
    {
        auto budget = ParkedResponseBudget{100U};
        auto const first = make_pair();
        auto const second = make_pair();
        auto hold = budget.try_hold("a", 60U, first.server.get());
        REQUIRE(hold.has_value());

        WHEN("the same client asks for 60 more, gives the first back, and asks again")
        {
            auto const refused = budget.try_hold("a", 60U, second.server.get());
            auto moved = std::move(hold);
            hold.reset();
            auto const held_after_move = budget.held_bytes();
            {
                auto const gone = std::move(moved);
            }
            auto const admitted = budget.try_hold("a", 60U, second.server.get());

            THEN("it is refused while the first is held, and nobody is shut down")
            {
                REQUIRE_FALSE(refused.has_value());
                REQUIRE(held_after_move == 60U);
                REQUIRE(admitted.has_value());
                REQUIRE(budget.held_bytes() == 60U);
                REQUIRE(budget.held_responses() == 1U);
                REQUIRE_FALSE(was_shut_down(first));
                REQUIRE_FALSE(was_shut_down(second));
            }
        }
    }
}

SCENARIO("A full budget takes the largest place of the client that holds the most", "[homeserver][http][adr-0970]")
{
    GIVEN("a budget of 100 that one client fills with 30, 50 and 10, and another with 10")
    {
        auto budget = ParkedResponseBudget{100U};
        auto const small = make_pair();
        auto const large = make_pair();
        auto const tiny = make_pair();
        auto const other = make_pair();
        auto const next = make_pair();
        auto small_hold = budget.try_hold("greedy", 30U, small.server.get());
        auto large_hold = budget.try_hold("greedy", 50U, large.server.get());
        auto tiny_hold = budget.try_hold("greedy", 10U, tiny.server.get());
        auto other_hold = budget.try_hold("other", 10U, other.server.get());
        REQUIRE((small_hold.has_value() && large_hold.has_value() && tiny_hold.has_value() && other_hold.has_value()));

        WHEN("a third client asks for 20")
        {
            auto const admitted = budget.try_hold("third", 20U, next.server.get());

            THEN("it is admitted, and only the largest response of the first client is shut down")
            {
                REQUIRE(merovingian::tests::require_value(admitted).evicted_responses() == 1U);
                REQUIRE(merovingian::tests::require_value(admitted).evicted_bytes() == 50U);
                REQUIRE(merovingian::tests::require_value(small_hold).evicted_responses() == 0U);
                REQUIRE(was_shut_down(large));
                REQUIRE_FALSE(was_shut_down(small));
                REQUIRE_FALSE(was_shut_down(tiny));
                REQUIRE_FALSE(was_shut_down(other));
                // Its connection learns of it from the hold: not every system's poll() tells of the shutdown.
                REQUIRE(merovingian::tests::require_value(large_hold).evicted());
                REQUIRE_FALSE(merovingian::tests::require_value(small_hold).evicted());
                REQUIRE_FALSE(merovingian::tests::require_value(admitted).evicted());
                REQUIRE(budget.held_bytes() == 70U);
                REQUIRE(budget.held_responses() == 4U);
            }

            THEN("the place that was taken is not given back a second time")
            {
                large_hold.reset();
                REQUIRE(budget.held_bytes() == 70U);
            }
        }

        WHEN("the first client asks for more, or another for more than the first holds")
        {
            auto const more = budget.try_hold("greedy", 20U, next.server.get());
            auto const huge = budget.try_hold("other", 90U, next.server.get());

            THEN("both are refused, and nobody loses a place for it")
            {
                REQUIRE_FALSE(more.has_value());
                REQUIRE_FALSE(huge.has_value());
                REQUIRE(budget.held_bytes() == 100U);
                REQUIRE_FALSE(was_shut_down(small));
                REQUIRE_FALSE(was_shut_down(large));
                REQUIRE_FALSE(was_shut_down(tiny));
                REQUIRE_FALSE(was_shut_down(other));
            }
        }
    }
}

SCENARIO("A response larger than the whole budget is admitted alone", "[homeserver][http][adr-0970]")
{
    GIVEN("a budget of 100")
    {
        auto budget = ParkedResponseBudget{100U};
        auto const first = make_pair();
        auto const second = make_pair();

        WHEN("a response of 150 comes while nothing is held, and then a second one of another client")
        {
            auto const large = budget.try_hold("a", 150U, first.server.get());
            auto const admitted_alone = large.has_value();
            auto const next = budget.try_hold("b", 10U, second.server.get());

            THEN("the large one had its place, and gives it up to the small one")
            {
                REQUIRE(admitted_alone);
                REQUIRE(next.has_value());
                REQUIRE(was_shut_down(first));
                REQUIRE(budget.held_bytes() == 10U);
            }
        }
    }
}
