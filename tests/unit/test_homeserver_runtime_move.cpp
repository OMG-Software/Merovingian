// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// What a HomeserverRuntime still holds after it is moved. main takes the runtime out of its start result by moving it,
// so state the move leaves behind is lost, and an audit sink left on the old database dangles (ADR-0994).
// tests/runtime_move/ proves the same moves allocate nothing.

#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/LocalDatabaseScope.hpp"

#include <catch2/catch_test_macros.hpp>

#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace
{

using merovingian::homeserver::current_audit_database;
using merovingian::homeserver::HomeserverRuntime;

[[nodiscard]] auto seen_ids(HomeserverRuntime const& runtime) -> std::vector<std::string>
{
    return {runtime.livekit_webhook_seen_ids.begin(), runtime.livekit_webhook_seen_ids.end()};
}

// The addresses of the objects the runtime holds through a pointer so that they survive a move at a fixed address.
[[nodiscard]] auto held_objects(HomeserverRuntime const& runtime) -> std::vector<void const*>
{
    return {
        runtime.send_join_plan_cache.get(),    runtime.remote_media_fetch_coalescer.get(),
        runtime.media_upload_notifier.get(),   runtime.pending_upload_waits.get(),
        runtime.push_gateway_in_flight_.get(), runtime.push_retry_queue_.get(),
        runtime.email_digest_queue_.get(),
    };
}

} // namespace

SCENARIO("A moved runtime keeps the LiveKit webhook IDs it has seen, oldest first", "[homeserver][runtime][move]")
{
    auto const expected = std::vector<std::string>{"EV_first", "EV_second", "EV_third"};

    GIVEN("a runtime that has seen three webhook events")
    {
        auto source = HomeserverRuntime{};
        source.livekit_webhook_seen_ids.assign(expected.begin(), expected.end());

        WHEN("another runtime is move-constructed from it")
        {
            auto const moved = HomeserverRuntime{std::move(source)};

            THEN("the new runtime remembers the same events in the same order")
            {
                REQUIRE(seen_ids(moved) == expected);
            }
        }
    }

    GIVEN("a runtime that has seen three webhook events, and one that has seen another event")
    {
        auto source = HomeserverRuntime{};
        source.livekit_webhook_seen_ids.assign(expected.begin(), expected.end());
        auto target = HomeserverRuntime{};
        target.livekit_webhook_seen_ids.emplace_back("EV_of_the_target");

        WHEN("the first is move-assigned to the second")
        {
            target = std::move(source);

            THEN("the target remembers the source's events in order, and not its own")
            {
                REQUIRE(seen_ids(target) == expected);
            }
        }
    }
}

SCENARIO("A moved runtime takes the objects held for a stable address with it", "[homeserver][runtime][move]")
{
    GIVEN("a runtime and the addresses of the objects it holds")
    {
        auto source = HomeserverRuntime{};
        auto const expected = held_objects(source);

        WHEN("another runtime is move-constructed from it")
        {
            auto const moved = HomeserverRuntime{std::move(source)};

            THEN("the new runtime holds the same objects")
            {
                REQUIRE(held_objects(moved) == expected);
            }
        }
    }

    GIVEN("two runtimes and the addresses of the objects the first holds")
    {
        auto source = HomeserverRuntime{};
        auto const expected = held_objects(source);
        auto target = HomeserverRuntime{};

        WHEN("the first is move-assigned to the second")
        {
            target = std::move(source);

            THEN("the second holds the first's objects")
            {
                REQUIRE(held_objects(target) == expected);
            }
        }
    }
}

SCENARIO("The audit sink follows a runtime that is moved", "[homeserver][runtime][move][audit]")
{
    GIVEN("a runtime whose construction pointed the audit sink at its database")
    {
        auto source = std::make_unique<HomeserverRuntime>();
        REQUIRE(current_audit_database() == &source->database);

        WHEN("another runtime is move-constructed from it and the source is destroyed")
        {
            auto moved = std::make_unique<HomeserverRuntime>(std::move(*source));
            auto* const after_move = current_audit_database();
            source.reset();
            auto* const after_source_destroyed = current_audit_database();
            auto* const new_database = &moved->database;
            moved.reset();

            THEN("the sink points at the new runtime's database until that runtime is destroyed too")
            {
                REQUIRE(after_move == new_database);
                REQUIRE(after_source_destroyed == new_database);
                REQUIRE(current_audit_database() == nullptr);
            }
        }
    }

    GIVEN("two runtimes, with the audit sink at the database of the one built last")
    {
        auto target = std::make_unique<HomeserverRuntime>();
        auto source = std::make_unique<HomeserverRuntime>();
        REQUIRE(current_audit_database() == &source->database);

        WHEN("the last one is move-assigned to the first and then destroyed")
        {
            *target = std::move(*source);
            auto* const after_move = current_audit_database();
            source.reset();
            auto* const after_source_destroyed = current_audit_database();
            auto* const new_database = &target->database;
            target.reset();

            THEN("the sink points at the target's database until the target is destroyed too")
            {
                REQUIRE(after_move == new_database);
                REQUIRE(after_source_destroyed == new_database);
                REQUIRE(current_audit_database() == nullptr);
            }
        }
    }
}
