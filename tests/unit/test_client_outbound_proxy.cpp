// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// HTTP-2 / OUT-7 / ADR-0079: the policy, deadline and admission helpers that
// bound client-triggered outbound proxying. Tags: [http-2][out-7][homeserver].

#include "../support/InMemoryDatabaseConfig.hpp"
#include "../support/MasterKey.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/homeserver/ClientOutboundProxy.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/OutboundDeadline.hpp"
#include "merovingian/homeserver/OutboundSlotShare.hpp"
#include "merovingian/homeserver/RuntimeStartResult.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace merovingian::homeserver;

SCENARIO("The client outbound proxy caps are derived from the main request pool size",
         "[http-2][out-7][homeserver][adr0751]")
{
    GIVEN("the shipped pool size")
    {
        auto const policy = default_client_outbound_proxy_policy();

        THEN("the global cap is half the default pool of sixteen and each client may hold three calls")
        {
            // HTTP-1 made the pool configurable (server.http.request_threads,
            // default 16); the default policy follows the default pool.
            REQUIRE(default_main_request_pool_threads == 16U);
            REQUIRE(policy.global_cap == default_main_request_pool_threads / 2U);
            REQUIRE(policy.global_cap == 8U);
            // ADR-0751: three, the default of server.http.client_outbound_max_per_client.
            REQUIRE(default_client_outbound_max_per_client == 3U);
            REQUIRE(policy.per_client_cap == 3U);
        }

        THEN("directory lookups get at most ten seconds and remote media at most thirty")
        {
            REQUIRE(policy.directory_deadline_seconds <= 10U);
            REQUIRE(policy.media_deadline_seconds <= 30U);
        }

        THEN("a refused caller is told to retry in one second")
        {
            REQUIRE(policy.retry_after_ms == 1000U);
        }
    }

    GIVEN("a different pool size")
    {
        THEN("the global cap follows it and is never zero")
        {
            REQUIRE(client_outbound_proxy_policy_for_pool(32U).global_cap == 16U);
            REQUIRE(client_outbound_proxy_policy_for_pool(1U).global_cap == 1U);
            REQUIRE(client_outbound_proxy_policy_for_pool(0U).global_cap == 1U);
        }

        THEN("the per-client cap is the configured one, never zero and never above the global cap (ADR-0751)")
        {
            REQUIRE(client_outbound_proxy_policy_for_pool(32U, 5U).per_client_cap == 5U);
            REQUIRE(client_outbound_proxy_policy_for_pool(32U, 16U).per_client_cap == 16U);
            REQUIRE(client_outbound_proxy_policy_for_pool(32U, 200U).per_client_cap == 16U);
            REQUIRE(client_outbound_proxy_policy_for_pool(4U).per_client_cap == 2U);
            REQUIRE(client_outbound_proxy_policy_for_pool(32U, 0U).per_client_cap == 1U);
            REQUIRE(client_outbound_proxy_policy_for_pool(0U, 3U).per_client_cap == 1U);
        }

        THEN("the leave reserve is an eighth of it, and from seven threads on the three limits leave a thread free")
        {
            REQUIRE(client_outbound_proxy_policy_for_pool(32U).leave_reserve_global_cap == 4U);
            REQUIRE(client_outbound_proxy_policy_for_pool(16U).leave_reserve_global_cap == 2U);
            REQUIRE(client_outbound_proxy_policy_for_pool(4U).leave_reserve_global_cap == 1U);
            REQUIRE(client_outbound_proxy_policy_for_pool(0U).leave_reserve_global_cap == 1U);
            REQUIRE(default_client_outbound_proxy_policy().leave_reserve_global_cap ==
                    ClientOutboundProxyPolicy{}.leave_reserve_global_cap);
            // The configuration accepts 4 to 256.
            for (auto threads = 7U; threads <= 256U; ++threads)
            {
                auto const policy = client_outbound_proxy_policy_for_pool(threads);
                CAPTURE(threads);
                REQUIRE(policy.global_cap + policy.leave_reserve_global_cap + policy.policy_server_global_cap <
                        threads);
            }
        }
    }
}

SCENARIO("A runtime starts with the default client outbound proxy policy and an empty budget",
         "[http-2][out-7][homeserver]")
{
    GIVEN("a fresh runtime")
    {
        auto runtime = HomeserverRuntime{};

        THEN("the policy is the default and nothing is in flight")
        {
            REQUIRE(runtime.client_outbound_proxy_policy.global_cap ==
                    default_client_outbound_proxy_policy().global_cap);
            REQUIRE(runtime.client_outbound_budget != nullptr);
            REQUIRE(runtime.client_outbound_budget->active() == 0U);
        }
    }
}

SCENARIO("Admission to client outbound proxying honours the runtime policy", "[http-2][out-7][homeserver][adr0751]")
{
    GIVEN("a runtime with the default policy")
    {
        auto runtime = HomeserverRuntime{};

        WHEN("one client holds as many slots as the per-client cap, three by default (ADR-0751)")
        {
            REQUIRE(runtime.client_outbound_proxy_policy.per_client_cap == 3U);
            auto held = std::vector<std::optional<merovingian::http::InFlightBudget::Slot>>{};
            auto all_admitted = true;
            for (auto index = 0U; index < runtime.client_outbound_proxy_policy.per_client_cap; ++index)
            {
                held.push_back(admit_client_outbound_proxy(runtime, "192.0.2.1"));
                all_admitted = all_admitted && held.back().has_value();
            }
            REQUIRE(all_admitted);

            THEN("the same client is refused one more and another is admitted")
            {
                REQUIRE_FALSE(admit_client_outbound_proxy(runtime, "192.0.2.1").has_value());
                REQUIRE(admit_client_outbound_proxy(runtime, "192.0.2.2").has_value());
            }
        }

        WHEN("as many different clients as the global cap hold slots")
        {
            auto held = std::vector<std::optional<merovingian::http::InFlightBudget::Slot>>{};
            auto all_admitted = true;
            for (auto index = 0U; index < runtime.client_outbound_proxy_policy.global_cap; ++index)
            {
                held.push_back(admit_client_outbound_proxy(runtime, "192.0.2." + std::to_string(index + 1U)));
                all_admitted = all_admitted && held.back().has_value();
            }
            REQUIRE(all_admitted);

            THEN("one more client is refused")
            {
                REQUIRE_FALSE(admit_client_outbound_proxy(runtime, "198.51.100.1").has_value());
            }
        }
    }

    GIVEN("a runtime whose policy is lowered after start")
    {
        auto runtime = HomeserverRuntime{};
        runtime.client_outbound_proxy_policy.global_cap = 1U;

        THEN("the lowered cap applies to the next admission")
        {
            auto const first = admit_client_outbound_proxy(runtime, "192.0.2.1");
            REQUIRE(first.has_value());
            REQUIRE_FALSE(admit_client_outbound_proxy(runtime, "192.0.2.2").has_value());
        }
    }
}

SCENARIO("A client outbound deadline only ever shortens the configured remote timeout", "[http-2][out-7][homeserver]")
{
    GIVEN("a runtime")
    {
        auto runtime = HomeserverRuntime{};

        WHEN("the operator's remote timeout is the shipped 60 seconds")
        {
            runtime.federation.config.remote_timeout_seconds = 60U;

            THEN("the short deadline wins")
            {
                REQUIRE(effective_client_outbound_deadline(runtime, 10U) == 10U);
                REQUIRE(effective_client_outbound_deadline(runtime, 30U) == 30U);
            }
        }

        WHEN("the operator configured a remote timeout shorter than the policy deadline")
        {
            runtime.federation.config.remote_timeout_seconds = 5U;

            THEN("the operator's value wins")
            {
                REQUIRE(effective_client_outbound_deadline(runtime, 10U) == 5U);
            }
        }

        WHEN("no remote timeout is configured")
        {
            runtime.federation.config.remote_timeout_seconds = 0U;

            THEN("the policy deadline is used unchanged")
            {
                REQUIRE(effective_client_outbound_deadline(runtime, 10U) == 10U);
            }
        }
    }
}

SCENARIO("An outbound deadline reports the time left and when it has passed", "[http-2][out-7][homeserver]")
{
    GIVEN("a ten second deadline")
    {
        auto const deadline = OutboundDeadline{10U};

        THEN("it has not expired and at most ten seconds remain, rounded up")
        {
            REQUIRE_FALSE(deadline.expired());
            REQUIRE(deadline.remaining_seconds() >= 9U);
            REQUIRE(deadline.remaining_seconds() <= 10U);
        }
    }

    GIVEN("a deadline of zero seconds")
    {
        auto const deadline = OutboundDeadline{0U};

        THEN("it is already expired with nothing left")
        {
            REQUIRE(deadline.expired());
            REQUIRE(deadline.remaining_seconds() == 0U);
        }
    }

    GIVEN("a one second deadline that has been partly used")
    {
        auto const deadline = OutboundDeadline{1U};
        std::this_thread::sleep_for(std::chrono::milliseconds{50});

        THEN("the sub-second remainder still rounds up to one second")
        {
            REQUIRE(deadline.remaining_seconds() == 1U);
        }
    }
}

SCENARIO("A leave takes a slot of the reserve when it finds no other",
         "[homeserver][membership-exchange-slot][adr-0927]")
{
    GIVEN("a runtime in which a user has as many exchanges as one account may have")
    {
        auto runtime = HomeserverRuntime{};
        auto const cap = runtime.client_outbound_proxy_policy.leave_reserve_global_cap;
        auto joins = std::vector<OutboundSlotShare>{};
        while (auto slots = admit_membership_exchange(runtime, "192.0.2.1", "@alice:example.org"))
        {
            joins.push_back(std::move(*slots));
        }
        REQUIRE(joins.size() == runtime.client_outbound_proxy_policy.per_client_cap);

        WHEN("the user leaves two rooms at once")
        {
            auto first = admit_leave_exchange(runtime, "192.0.2.1", "@alice:example.org");
            auto const second = admit_leave_exchange(runtime, "198.51.100.1", "@alice:example.org");

            THEN("the first takes the user's one slot of the reserve, and the second waits for it")
            {
                REQUIRE(first.has_value());
                REQUIRE_FALSE(second.has_value());
                REQUIRE(runtime.leave_reserve_budget->active("@alice:example.org") == 1U);
                first.reset();
                REQUIRE(runtime.leave_reserve_budget->active() == 0U);
                REQUIRE(admit_leave_exchange(runtime, "198.51.100.1", "@alice:example.org").has_value());
            }
        }

        WHEN("an ordinary slot comes back")
        {
            joins.pop_back();
            auto const leave = admit_leave_exchange(runtime, "192.0.2.1", "@alice:example.org");

            THEN("the leave takes that one")
            {
                REQUIRE(leave.has_value());
                REQUIRE(runtime.leave_reserve_budget->active() == 0U);
                REQUIRE(runtime.membership_exchange_budget->active("@alice:example.org") == joins.size() + 1U);
            }
        }

        WHEN("more users than the reserve has slots leave from the same address")
        {
            auto leaves = std::vector<std::optional<OutboundSlotShare>>{};
            for (auto index = 0U; index <= cap; ++index)
            {
                leaves.push_back(
                    admit_leave_exchange(runtime, "192.0.2.1", "@user" + std::to_string(index) + ":example.org"));
            }

            THEN("the last is refused")
            {
                REQUIRE(std::ranges::count_if(leaves, [](auto const& leave) {
                            return leave.has_value();
                        }) == cap);
                REQUIRE_FALSE(leaves.back().has_value());
            }
        }
    }
}

SCENARIO("The outbound slots survive a move of the runtime", "[homeserver][membership-exchange-slot][adr-0927]")
{
    GIVEN("a runtime with an exchange and a leave in flight")
    {
        // All before the slots: a slot must not outlive the runtime that has its budget.
        auto source = HomeserverRuntime{};
        auto constructed = std::optional<HomeserverRuntime>{};
        auto assigned = HomeserverRuntime{};
        source.client_outbound_proxy_policy.per_client_cap = 1U;
        auto const exchange = admit_membership_exchange(source, "192.0.2.1", "@alice:example.org");
        auto const leave = admit_leave_exchange(source, "192.0.2.1", "@alice:example.org");
        REQUIRE(exchange.has_value());
        REQUIRE(leave.has_value());
        auto const all_counted = [](HomeserverRuntime const& runtime) {
            return runtime.client_outbound_budget->active() == 1U &&
                   runtime.membership_exchange_budget->active("@alice:example.org") == 1U &&
                   runtime.leave_reserve_budget->active("@alice:example.org") == 1U;
        };
        REQUIRE(all_counted(source));

        THEN("they count against the runtime constructed from it, and against one it is assigned to")
        {
            constructed.emplace(std::move(source));
            REQUIRE(all_counted(*constructed));
            assigned = *std::move(constructed);
            REQUIRE(all_counted(assigned));
            REQUIRE_FALSE(admit_leave_exchange(assigned, "192.0.2.1", "@alice:example.org").has_value());
        }
    }
}
