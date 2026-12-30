// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// HomeserverRuntime's move operations are noexcept, so an allocation that fails inside one ends the process
// (ADR-0994). A static_assert cannot see an allocation there: the compiler trusts the declaration, and a member the
// move constructor does not name runs its default initialiser instead. This binary counts the allocations.
//
// It is an executable of its own because it replaces the global operator new and operator delete.

#include "merovingian/homeserver/HomeserverRuntime.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <new>
#include <string>
#include <utility>

namespace
{

// The calling thread's allocations through the global operator new since the thread started.
thread_local auto allocation_count = std::size_t{0U};

constexpr auto default_new_alignment = std::align_val_t{__STDCPP_DEFAULT_NEW_ALIGNMENT__};

// A runtime whose containers hold something, so a member that is copied instead of moved allocates.
auto fill(merovingian::homeserver::HomeserverRuntime& runtime) -> void
{
    auto const long_text = std::string(128U, 'x');
    runtime.livekit_webhook_seen_ids.push_back(long_text);
    runtime.database.audit_events.emplace_back();
    runtime.admin_scrape_token_hash = long_text;
    runtime.room_typing_stream_id.emplace(long_text, 1U);
    runtime.config.server().server_name = long_text;
}

} // namespace

// The replacements count, then hand over to the aligned forms, which the standard library implements separately. An
// array or nothrow new reaches the plain form by default. An allocation of an over-aligned type is not counted.
auto operator new(std::size_t size) -> void*
{
    ++allocation_count;
    return ::operator new(size, default_new_alignment);
}

auto operator new(std::size_t size, std::nothrow_t const& tag) noexcept -> void*
{
    ++allocation_count;
    return ::operator new(size, default_new_alignment, tag);
}

auto operator delete(void* memory) noexcept -> void
{
    ::operator delete(memory, default_new_alignment);
}

auto operator delete(void* memory, std::size_t) noexcept -> void
{
    ::operator delete(memory, default_new_alignment);
}

SCENARIO("Moving a homeserver runtime allocates nothing", "[homeserver][runtime][move]")
{
    GIVEN("a runtime that holds state, whose construction the counter saw")
    {
        auto const before_construction = allocation_count;
        auto source = merovingian::homeserver::HomeserverRuntime{};
        REQUIRE(allocation_count > before_construction);
        fill(source);

        WHEN("another runtime is move-constructed from it")
        {
            auto const before = allocation_count;
            auto const moved = merovingian::homeserver::HomeserverRuntime{std::move(source)};
            auto const after = allocation_count;

            THEN("the move constructor allocated nothing")
            {
                REQUIRE(after - before == 0U);
                REQUIRE(moved.livekit_webhook_seen_ids.size() == 1U);
            }
        }

        WHEN("it is move-assigned to a runtime that holds state of its own")
        {
            auto target = merovingian::homeserver::HomeserverRuntime{};
            fill(target);
            auto const before = allocation_count;
            target = std::move(source);
            auto const after = allocation_count;

            THEN("the move assignment allocated nothing")
            {
                REQUIRE(after - before == 0U);
                REQUIRE(target.livekit_webhook_seen_ids.size() == 1U);
            }
        }
    }
}
