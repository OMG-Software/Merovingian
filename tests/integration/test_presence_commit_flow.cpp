// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Presence is written with one commit for each EDU and for each pass of the idle sweep, whatever they name (ADR-0958).
// Each commit waits for the disk with runtime.mutex held, so two commits for each entry let one EDU of 5 kB stop every
// other request for the time of 200 of them. The cost is counted with `committed_transaction_count`, never timed.
//
// Spec: Matrix Server-Server API v1.19, "Presence"
// URL:  ../../docs/matrix-v1.19-spec/server-server-api.md#presence

#include "../support/E2eeCapsSupport.hpp"
#include "../support/InboundEduSupport.hpp"
#include "merovingian/database/PersistentPresence.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/federation/EduDispositionStatus.hpp"
#include "merovingian/federation/EduType.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/PresenceService.hpp"
#include "merovingian/sync/SyncNotifier.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>

namespace
{

namespace db = merovingian::database;
using merovingian::federation::EduDispositionStatus;
using merovingian::homeserver::ClientServerRuntime;
using merovingian::tests::remote_user_name;

constexpr auto room = std::string_view{"!busy:example.org"};

[[nodiscard]] auto deliver(ClientServerRuntime& runtime, std::string entries)
    -> merovingian::federation::EduDispositionResult
{
    return merovingian::tests::deliver_remote_edu(runtime, merovingian::federation::EduType::presence, "m.presence",
                                                  R"({"push":[)" + std::move(entries) + "]}");
}

[[nodiscard]] auto entry(std::string const& user, std::string_view presence, std::string_view status,
                         std::int64_t last_active_ago) -> std::string
{
    return R"({"user_id":")" + user + R"(","presence":")" + std::string{presence} + R"(","status_msg":")" +
           std::string{status} + R"(","last_active_ago":)" + std::to_string(last_active_ago) + "}";
}

// One entry for each of `users` users.
[[nodiscard]] auto entry_for_each(std::size_t users, std::string_view presence, std::int64_t last_active_ago)
    -> std::string
{
    auto entries = std::string{};
    for (auto index = std::size_t{0U}; index < users; ++index)
    {
        entries += (index == 0U ? "" : ",") + entry(remote_user_name(index), presence, "here", last_active_ago);
    }
    return entries;
}

} // namespace

SCENARIO("a presence EDU is one commit, however many entries it has", "[integration][presence][federation][security]")
{
    GIVEN("alice in a room with 100 users of the sending server")
    {
        auto started = merovingian::homeserver::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto& store = runtime.homeserver.database.persistent_store;
        merovingian::tests::join_remote_users(runtime, room, 100U);

        WHEN("an EDU names one user 100 times")
        {
            // The states alternate, so each entry is a change from the one before it and none can be skipped as a
            // repeat.
            auto entries = std::string{};
            for (auto index = 0; index < 100; ++index)
            {
                entries +=
                    (index == 0 ? "" : ",") + entry(remote_user_name(7U), index % 2 == 0 ? "unavailable" : "online",
                                                    "status " + std::to_string(index), 5000);
            }
            auto const commits = db::committed_transaction_count(store);
            auto const position = store.next_sync_stream_id;
            auto const result = deliver(runtime, std::move(entries));

            THEN("the last entry is stored, with one commit and one stream position")
            {
                REQUIRE(result.status == EduDispositionStatus::accepted);
                REQUIRE(db::committed_transaction_count(store) - commits == 1U);
                REQUIRE(store.presence_states.size() == 1U);
                auto const* row = db::find_presence_state(store, remote_user_name(7U));
                REQUIRE(row != nullptr);
                REQUIRE(row->presence == "online");
                REQUIRE(row->status_msg == "status 99");
                REQUIRE(store.next_sync_stream_id == position + 1U);
                REQUIRE(row->stream_id == position + 1U);
            }
        }

        WHEN("an EDU names 100 users")
        {
            auto const commits = db::committed_transaction_count(store);
            auto const result = deliver(runtime, entry_for_each(100U, "online", 5000));

            THEN("each is stored at its own stream position, with one commit")
            {
                REQUIRE(result.status == EduDispositionStatus::accepted);
                REQUIRE(db::committed_transaction_count(store) - commits == 1U);
                REQUIRE(store.presence_states.size() == 100U);
                REQUIRE(std::ranges::adjacent_find(store.presence_states, [](auto const& left, auto const& right) {
                            return left.stream_id >= right.stream_id;
                        }) == store.presence_states.end());
                REQUIRE(store.presence_states.back().stream_id == store.next_sync_stream_id);
            }
        }

        WHEN("an EDU says again what is stored, while a sync waits")
        {
            // 20 seconds of newer activity: less than the minute from which it counts as a change.
            std::ignore = deliver(runtime, entry_for_each(100U, "online", 60'000));
            REQUIRE(runtime.homeserver.sync_notifier != nullptr);
            auto const cursor = runtime.homeserver.sync_notifier->observe("@alice:example.org");
            auto const commits = db::committed_transaction_count(store);
            auto const position = store.next_sync_stream_id;
            auto const result = deliver(runtime, entry_for_each(100U, "online", 40'000));

            THEN("nothing is written and no sync is told, but the newer activity is known")
            {
                REQUIRE(result.status == EduDispositionStatus::accepted);
                REQUIRE(db::committed_transaction_count(store) == commits);
                REQUIRE(store.next_sync_stream_id == position);
                auto const* row = db::find_presence_state(store, remote_user_name(3U));
                REQUIRE(row != nullptr);
                REQUIRE(row->last_active_ago == 40'000);
                REQUIRE_FALSE(runtime.homeserver.sync_notifier->moved_since(cursor));
            }
        }

        WHEN("the last activity moves on in steps of less than a minute")
        {
            constexpr auto start = std::int64_t{600'000};
            // Two steps are 50 seconds and three are 75, so the minute passes with the third.
            constexpr auto step = std::int64_t{25'000};
            std::ignore = deliver(runtime, entry(remote_user_name(1U), "online", "here", start));
            auto const position = store.next_sync_stream_id;
            auto const cursor = runtime.homeserver.sync_notifier->observe("@alice:example.org");
            std::ignore = deliver(runtime, entry(remote_user_name(1U), "online", "here", start - step));
            std::ignore = deliver(runtime, entry(remote_user_name(1U), "online", "here", start - 2 * step));
            auto const after_two = store.next_sync_stream_id;
            auto const told_after_two = runtime.homeserver.sync_notifier->moved_since(cursor);
            std::ignore = deliver(runtime, entry(remote_user_name(1U), "online", "here", start - 3 * step));

            THEN("they are one change once they add up to a minute")
            {
                CHECK(after_two == position);
                CHECK_FALSE(told_after_two);
                CHECK(store.next_sync_stream_id == position + 1U);
                CHECK(runtime.homeserver.sync_notifier->moved_since(cursor));
            }
        }

        WHEN("an EDU says three times that a user was active longer ago than there is time")
        {
            // The time of the activity would be far before the start of the clock, where a subtraction must not wrap
            // around.
            constexpr auto longest = std::numeric_limits<std::int64_t>::max();
            std::ignore = deliver(runtime, entry(remote_user_name(1U), "online", "here", longest));
            auto const position = store.next_sync_stream_id;
            std::ignore = deliver(runtime, entry(remote_user_name(1U), "online", "here", longest));
            std::ignore = deliver(runtime, entry(remote_user_name(1U), "online", "here", longest));

            THEN("the repeats are no change")
            {
                CHECK(store.next_sync_stream_id == position);
            }
        }

        WHEN("an EDU reports that a user was active much later than the stored state says")
        {
            std::ignore = deliver(runtime, entry(remote_user_name(1U), "online", "here", 600'000));
            auto const position = store.next_sync_stream_id;
            std::ignore = deliver(runtime, entry(remote_user_name(1U), "online", "here", 1000));

            THEN("it is a change, and syncs are told")
            {
                auto const* row = db::find_presence_state(store, remote_user_name(1U));
                REQUIRE(row != nullptr);
                REQUIRE(row->last_active_ago == 1000);
                REQUIRE(row->stream_id == position + 1U);
            }
        }

        WHEN("one entry of three has a status with a NUL, which no database text can hold")
        {
            // The NUL is escaped, so the EDU is valid JSON: only the database cannot hold it.
            auto const result = deliver(runtime, entry_for_each(2U, "online", 5000) + "," +
                                                     entry(remote_user_name(2U), "online", R"(a\u0000b)", 5000));

            THEN("that entry is left out alone")
            {
                REQUIRE(result.status == EduDispositionStatus::rejected_invalid);
                REQUIRE(store.presence_states.size() == 2U);
                REQUIRE(db::find_presence_state(store, remote_user_name(2U)) == nullptr);
            }
        }

        WHEN("an entry after two good ones speaks for a user of another server")
        {
            auto const result = deliver(runtime, entry_for_each(2U, "online", 5000) + "," +
                                                     entry("@eve:other.example", "online", "spoof", 5000));

            THEN("the EDU is refused, and only the sender's own users before it are stored")
            {
                REQUIRE(result.status == EduDispositionStatus::rejected_invalid);
                REQUIRE(store.presence_states.size() == 2U);
                REQUIRE(db::find_presence_state(store, "@eve:other.example") == nullptr);
            }
        }
    }
}

SCENARIO("a pass of the idle sweep is one commit, however many accounts are idle",
         "[integration][presence][idle][security]")
{
    GIVEN("as many idle local users as one pass sets unavailable")
    {
        auto started = merovingian::homeserver::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto& store = runtime.homeserver.database.persistent_store;
        for (auto index = std::size_t{0U}; index < merovingian::homeserver::presence_idle_max_per_pass; ++index)
        {
            auto row = db::PersistentPresence{};
            row.user_id = "@idle" + std::to_string(index) + ":example.org";
            row.presence = "online";
            row.observed_at_ms = merovingian::homeserver::presence_now_ms() - 600'000;
            auto const stored = db::upsert_presence(store, std::move(row));
            REQUIRE(stored);
        }

        WHEN("the sweep runs")
        {
            auto const commits = db::committed_transaction_count(store);
            std::ignore = merovingian::homeserver::run_presence_idle_sweep(runtime);

            THEN("all of them are unavailable after one commit")
            {
                REQUIRE(std::ranges::all_of(store.presence_states, [](db::PersistentPresence const& row) {
                    return row.presence == "unavailable" && !row.currently_active;
                }));
                REQUIRE(db::committed_transaction_count(store) - commits == 1U);
            }
        }
    }
}
