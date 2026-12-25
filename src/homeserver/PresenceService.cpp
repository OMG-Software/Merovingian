// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/homeserver/PresenceService.hpp"

#include "merovingian/auth/Identity.hpp"
#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/homeserver/AccountPresenceTracker.hpp"
#include "merovingian/homeserver/AppserviceEphemeral.hpp"
#include "merovingian/homeserver/PresenceRead.hpp"
#include "merovingian/homeserver/PresenceReadStatus.hpp"
#include "merovingian/homeserver/SyncPresenceMode.hpp"
#include "merovingian/observability/LogEventSeverity.hpp"
#include "merovingian/observability/SingleLog.hpp"
#include "merovingian/sync/SyncFilter.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <limits>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace merovingian::homeserver
{

// ADR-0875: a device's online ask goes stale exactly when the idle sweep would set its account unavailable. With the
// two apart, a background device's `unavailable` would win while the sweep still counts the user active, or a closed
// client would hold the account online past the sweep. This keeps the durations equal; the hold runs on the steady
// clock and the sweep on the wall clock, so a wall-clock step still moves them apart by the step (accepted in the ADR).
static_assert(AccountPresenceTracker::device_fresh_ms == presence_idle_timeout_ms,
              "a device's online ask must last exactly as long as the idle timeout");

namespace
{

    [[nodiscard]] auto string_member(std::string_view key, std::string_view value) -> canonicaljson::ObjectMember
    {
        return canonicaljson::make_member(std::string{key}, canonicaljson::Value{std::string{value}});
    }

    [[nodiscard]] auto find_member(canonicaljson::Object const& object, std::string_view key)
        -> canonicaljson::Value const*
    {
        for (auto const& member : object)
        {
            if (member.key == key)
            {
                return member.value.get();
            }
        }
        return nullptr;
    }

    // The members every presence body carries: `presence`, `status_msg` when set,
    // `last_active_ago` and `currently_active`.
    [[nodiscard]] auto base_content(database::PersistentPresence const& row, std::int64_t now_ms)
        -> canonicaljson::Object
    {
        auto content = canonicaljson::Object{};
        content.push_back(string_member("presence", row.presence));
        if (!row.status_msg.empty())
        {
            content.push_back(string_member("status_msg", row.status_msg));
        }
        content.push_back(
            canonicaljson::make_member("last_active_ago", canonicaljson::Value{presence_last_active_ago(row, now_ms)}));
        content.push_back(canonicaljson::make_member("currently_active", canonicaljson::Value{row.currently_active}));
        return content;
    }

    [[nodiscard]] auto find_row(database::PersistentStore const& store, std::string_view user_id)
    {
        return std::ranges::find_if(store.presence_states, [user_id](database::PersistentPresence const& row) {
            return row.user_id == user_id;
        });
    }

    [[nodiscard]] auto joined_rooms_of(database::PersistentStore const& store, std::string_view user)
        -> std::unordered_set<std::string_view>
    {
        auto rooms = std::unordered_set<std::string_view>{};
        for (auto const& membership : store.memberships)
        {
            if (membership.membership == "join" && membership.user_id == user)
            {
                rooms.insert(membership.room_id);
            }
        }
        return rooms;
    }

    [[nodiscard]] auto users_share_a_joined_room(database::PersistentStore const& store, std::string_view first,
                                                 std::string_view second) -> bool
    {
        auto const first_rooms = joined_rooms_of(store, first);
        if (first_rooms.empty())
        {
            return false;
        }
        return std::ranges::any_of(store.memberships, [&](database::PersistentMembership const& membership) {
            return membership.membership == "join" && membership.user_id == second &&
                   first_rooms.contains(membership.room_id);
        });
    }

    [[nodiscard]] auto is_local_user(HomeserverRuntime const& runtime, std::string_view user_id) -> bool
    {
        return auth::user_id_server_name(user_id) == runtime.config.server().server_name;
    }

    auto log_presence(std::string_view event, std::vector<observability::StructuredLogField> const& fields,
                      observability::LogEventSeverity severity = observability::LogEventSeverity::debug) -> void
    {
        observability::log_diagnostic("presence", event, fields, severity);
    }

} // namespace

auto presence_state_is_valid(std::string_view state) noexcept -> bool
{
    return state == "online" || state == "offline" || state == "unavailable";
}

auto presence_enabled(HomeserverRuntime const& runtime) noexcept -> bool
{
    return runtime.config.presence().enabled;
}

auto presence_now_ms() -> std::int64_t
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
        .count();
}

auto presence_limit_clock_ms(HomeserverRuntime const& runtime) -> std::int64_t
{
    auto const steady_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
            .count();
    return static_cast<std::int64_t>(steady_ms) + runtime.test_presence_clock_advance_ms;
}

auto report_presence_tracker_saturation(HomeserverRuntime& runtime, std::int64_t clock_ms) -> void
{
    auto& tracker = runtime.presence_tracker;
    if (auto const report = tracker.take_saturation_report(clock_ms); report.has_value())
    {
        // Aggregate only: the operator learns the tracker saturated, never which accounts were refused or evicted.
        log_presence("presence.tracker.full",
                     {
                         {"refused",  std::to_string(report->refused),         false},
                         {"evicted",  std::to_string(report->evicted),         false},
                         {"accounts", std::to_string(tracker.account_count()), false},
                         {"limit",    std::to_string(tracker.account_cap()),   false}
        },
                     observability::LogEventSeverity::warning);
    }
}

auto presence_last_active_ago(database::PersistentPresence const& row, std::int64_t now_ms) noexcept -> std::int64_t
{
    auto ago = std::max(row.last_active_ago, std::int64_t{0});
    if (row.observed_at_ms > 0 && now_ms > row.observed_at_ms)
    {
        auto const elapsed = now_ms - row.observed_at_ms;
        ago = ago > std::numeric_limits<std::int64_t>::max() - elapsed ? std::numeric_limits<std::int64_t>::max()
                                                                       : ago + elapsed;
    }
    return ago;
}

auto presence_event_content(database::PersistentStore const& store, database::PersistentPresence const& row,
                            std::int64_t now_ms) -> canonicaljson::Object
{
    auto content = base_content(row, now_ms);
    // Spec (m.presence): `displayname` and `avatar_url` are the user's current ones, "if any".
    if (auto const profile = database::find_profile(store, row.user_id); profile.has_value())
    {
        if (!profile->displayname.empty())
        {
            content.push_back(string_member("displayname", profile->displayname));
        }
        if (!profile->avatar_url.empty())
        {
            content.push_back(string_member("avatar_url", profile->avatar_url));
        }
    }
    return content;
}

auto presence_edu_content(database::PersistentPresence const& row, std::int64_t now_ms) -> std::string
{
    auto entry = canonicaljson::Object{};
    entry.push_back(string_member("user_id", row.user_id));
    for (auto& member : base_content(row, now_ms))
    {
        entry.push_back(std::move(member));
    }
    auto push = canonicaljson::Array{};
    push.push_back(canonicaljson::Value{std::move(entry)});
    auto content = canonicaljson::Object{};
    content.push_back(canonicaljson::make_member("push", canonicaljson::Value{std::move(push)}));
    auto const serialized = canonicaljson::serialize_canonical(canonicaljson::Value{std::move(content)});
    return serialized.error == canonicaljson::CanonicalJsonError::none ? serialized.output : std::string{};
}

auto record_presence(HomeserverRuntime& runtime, database::PersistentPresence row) -> bool
{
    auto rows = std::vector<database::PersistentPresence>{};
    rows.push_back(std::move(row));
    return record_presence_batch(runtime, std::move(rows));
}

auto record_presence_batch(HomeserverRuntime& runtime, std::vector<database::PersistentPresence> rows) -> bool
{
    auto const now_ms = presence_now_ms();
    for (auto& row : rows)
    {
        row.observed_at_ms = now_ms;
    }
    if (!database::upsert_presence_states(runtime.database.persistent_store, rows))
    {
        return false;
    }
    // Appservices that receive ephemeral data are told (R08), once the rows are durable.
    for (auto const& row : rows)
    {
        queue_appservice_presence(runtime, row);
    }
    return true;
}

auto expire_idle_presence(HomeserverRuntime& runtime, std::int64_t now_ms, std::size_t max_changes)
    -> std::vector<database::PersistentPresence>
{
    if (!presence_enabled(runtime))
    {
        return {};
    }
    // The pass also drops the devices and change windows that no longer speak for an account (ADR-0875). Its own
    // changes are neither limited nor noted: the server sets an account idle at most once per idle period, and a user
    // who comes back at once is marked online at once.
    runtime.presence_tracker.prune(presence_limit_clock_ms(runtime));
    // Chosen first, written after: recording a row must not run while the rows are being walked. At most `max_changes`
    // are chosen; the rest are found by the next pass.
    auto idle = std::vector<database::PersistentPresence>{};
    for (auto& row : runtime.database.persistent_store.presence_states)
    {
        if (row.presence != "online" || !is_local_user(runtime, row.user_id))
        {
            continue;
        }
        if (row.observed_at_ms <= 0)
        {
            // Loaded from the database: `observed_at_ms` is not stored, so the stored last active time would never
            // advance. The clock starts the first time the row is seen here (ADR-0492).
            row.observed_at_ms = now_ms;
        }
        if (idle.size() < max_changes && presence_last_active_ago(row, now_ms) > presence_idle_timeout_ms)
        {
            idle.push_back(row);
        }
    }
    for (auto& row : idle)
    {
        // The stored time since the user was active is as of an earlier moment; record_presence_batch restamps the row.
        row.last_active_ago = presence_last_active_ago(row, now_ms);
        row.presence = "unavailable";
        row.currently_active = false;
        row.observed_at_ms = now_ms;
    }
    // One commit for the pass (ADR-0958). When it fails nothing has changed, and the next pass finds the same accounts.
    if (!record_presence_batch(runtime, idle))
    {
        return {};
    }
    return idle;
}

auto note_local_message_activity(HomeserverRuntime& runtime, std::string_view user_id) -> void
{
    if (!presence_enabled(runtime))
    {
        return;
    }
    auto& rows = runtime.database.persistent_store.presence_states;
    auto const row = std::ranges::find_if(rows, [user_id](database::PersistentPresence const& current) {
        return current.user_id == user_id;
    });
    // No row is made for a user who has none, and a state the user chose (unavailable, offline) is not changed.
    if (row == rows.end() || row->presence != "online")
    {
        return;
    }
    row->last_active_ago = 0;
    row->observed_at_ms = presence_now_ms();
    row->currently_active = true;
}

auto read_presence(HomeserverRuntime const& runtime, std::string_view requester, std::string_view target)
    -> PresenceRead
{
    if (!presence_enabled(runtime))
    {
        return {PresenceReadStatus::not_found, {}};
    }
    auto const& store = runtime.database.persistent_store;
    if (target != requester && !users_share_a_joined_room(store, requester, target))
    {
        return {PresenceReadStatus::forbidden, {}};
    }
    auto const now_ms = presence_now_ms();
    auto const row = find_row(store, target);
    if (row != store.presence_states.end())
    {
        return {PresenceReadStatus::ok, base_content(*row, now_ms)};
    }
    if (!is_local_user(runtime, target))
    {
        return {PresenceReadStatus::not_found, {}};
    }
    // A local user who has not connected or set a presence is offline: "The user is not connected
    // to an event stream".
    auto fallback = database::PersistentPresence{};
    fallback.user_id = std::string{target};
    return {PresenceReadStatus::ok, base_content(fallback, now_ms)};
}

auto parse_sync_presence_mode(std::optional<std::string_view> value) noexcept -> std::optional<SyncPresenceMode>
{
    if (!value.has_value() || *value == "online")
    {
        return SyncPresenceMode::online;
    }
    if (*value == "unavailable")
    {
        return SyncPresenceMode::unavailable;
    }
    if (*value == "offline")
    {
        return SyncPresenceMode::offline;
    }
    return std::nullopt;
}

namespace
{

    // `apply_sync_presence` without the saturation report, so the report is made once, after every way out.
    [[nodiscard]] auto judge_sync_presence(HomeserverRuntime& runtime, std::string_view user, std::string_view device,
                                           SyncPresenceMode mode) -> std::optional<database::PersistentPresence>
    {
        if (!presence_enabled(runtime))
        {
            return std::nullopt;
        }
        auto& tracker = runtime.presence_tracker;
        auto const clock_ms = presence_limit_clock_ms(runtime);
        if (mode == SyncPresenceMode::offline)
        {
            // "offline": the client is not to be marked online, so it no longer holds the account online either.
            tracker.forget_device(user, device, clock_ms);
            return std::nullopt;
        }
        auto const asks_online = mode == SyncPresenceMode::online;
        auto const any_device_online = tracker.note_sync(user, device, asks_online, clock_ms);
        if (!asks_online && any_device_online)
        {
            // ADR-0875: another device of the account asked for online in the freshness time; online beats unavailable.
            // Logged only when the ask would have changed the stored state: an account already unavailable loses
            // nothing.
            if (auto const* const row = database::find_presence_state(runtime.database.persistent_store, user);
                row == nullptr || row->presence != "unavailable")
            {
                log_presence("presence.change.limited", {
                                                            {"actor",     std::string{user},   false},
                                                            {"device_id", std::string{device}, false},
                                                            {"presence",  "unavailable",       false},
                                                            {"cause",     "device_online",     false}
                });
            }
            return std::nullopt;
        }
        auto& store = runtime.database.persistent_store;
        auto const now_ms = presence_now_ms();
        auto const desired = asks_online ? std::string_view{"online"} : std::string_view{"unavailable"};
        auto* const existing = database::find_mutable_presence_state(store, user);
        if (existing != nullptr && existing->presence == desired)
        {
            if (asks_online)
            {
                // Still online: nothing to tell anyone, but the user did just do something.
                existing->last_active_ago = 0;
                existing->observed_at_ms = now_ms;
                existing->currently_active = true;
            }
            return std::nullopt;
        }
        if (auto const blocked = tracker.change_blocked_for_ms(user, clock_ms); blocked.has_value())
        {
            // ADR-0876: the first change in the window was kept, or the tracker has no room for the account; this one
            // is dropped, not kept for later.
            auto const tracker_full = tracker.is_full_for(user, clock_ms);
            if (tracker_full)
            {
                tracker.note_full_refusal();
            }
            auto const cause = std::string{tracker_full ? "tracker_full" : "window"};
            log_presence("presence.change.limited", {
                                                        {"actor",          std::string{user},        false},
                                                        {"device_id",      std::string{device},      false},
                                                        {"presence",       std::string{desired},     false},
                                                        {"cause",          cause,                    false},
                                                        {"retry_after_ms", std::to_string(*blocked), false}
            });
            return std::nullopt;
        }
        auto row = existing != nullptr ? *existing : database::PersistentPresence{};
        row.user_id = std::string{user};
        row.presence = std::string{desired};
        row.last_active_ago =
            asks_online || existing == nullptr ? std::int64_t{0} : presence_last_active_ago(*existing, now_ms);
        row.currently_active = asks_online;
        if (!record_presence(runtime, row))
        {
            return std::nullopt;
        }
        tracker.note_change(user, clock_ms);
        row.observed_at_ms = now_ms;
        return row;
    }

} // namespace

auto apply_sync_presence(HomeserverRuntime& runtime, std::string_view user, std::string_view device,
                         SyncPresenceMode mode) -> std::optional<database::PersistentPresence>
{
    auto changed = judge_sync_presence(runtime, user, device, mode);
    // ADR-0876: an eviction (by the sync's online ask or its change) or a refusal made above is reported here.
    report_presence_tracker_saturation(runtime, presence_limit_clock_ms(runtime));
    return changed;
}

auto build_sync_presence_events(database::PersistentStore const& store, sync::EventTypeFilter const& filter,
                                std::string_view user, bool has_since, std::uint64_t since_sync_stream_id,
                                std::uint64_t since_ordering, std::uint64_t sync_position, std::int64_t now_ms,
                                std::uint64_t& max_observed_stream_id) -> canonicaljson::Array
{
    auto events = canonicaljson::Array{};
    // Presence is shared only with users in a room the caller is joined to (Matrix v1.19
    // Presence security considerations). Two passes over the memberships, whatever the number
    // of rooms or presence rows.
    auto joined_rooms = std::unordered_set<std::string_view>{};
    auto newly_joined_rooms = std::unordered_set<std::string_view>{};
    auto const starts_in_window = [&](database::PersistentMembership const& membership) {
        return has_since && membership.stream_ordering > since_ordering && membership.stream_ordering <= sync_position;
    };
    // The caller's own rows, then each of their rooms' own rows, through the membership indexes, and the presence
    // rows of the users found, through the presence index: none of it reads a server-wide table (ADR-0659).
    database::for_each_user_membership_row(store, user, [&](database::PersistentMembership const& membership) {
        if (membership.membership == "join")
        {
            joined_rooms.insert(membership.room_id);
            if (starts_in_window(membership))
            {
                newly_joined_rooms.insert(membership.room_id);
            }
        }
    });
    auto visible_users = std::unordered_set<std::string_view>{};
    // Users who started sharing a room with the caller since the token: their presence is news
    // to the caller whenever it last changed.
    auto newly_visible_users = std::unordered_set<std::string_view>{};
    for (auto const room_id : joined_rooms)
    {
        database::for_each_room_membership_row(store, room_id, [&](database::PersistentMembership const& membership) {
            if (membership.membership != "join")
            {
                return;
            }
            visible_users.insert(membership.user_id);
            if (newly_joined_rooms.contains(room_id) || starts_in_window(membership))
            {
                newly_visible_users.insert(membership.user_id);
            }
        });
    }
    // The rows are emitted in storage order, as when the table was walked: the positions found are sorted.
    auto wanted = std::vector<database::PersistentPresence const*>{};
    for (auto const visible : visible_users)
    {
        if (visible == user)
        {
            continue;
        }
        if (auto const* row = database::find_presence_state(store, visible); row != nullptr)
        {
            wanted.push_back(row);
        }
    }
    std::ranges::sort(wanted);
    auto emitted = std::size_t{0U};
    for (auto const* row_pointer : wanted)
    {
        auto const& row = *row_pointer;
        if (row.stream_id <= since_sync_stream_id && !newly_visible_users.contains(row.user_id))
        {
            continue;
        }
        if (!sync::event_passes_filter(filter, "m.presence", row.user_id))
        {
            continue;
        }
        if (filter.limit != 0U && emitted >= filter.limit)
        {
            break;
        }
        auto event = canonicaljson::Object{};
        event.push_back(string_member("type", "m.presence"));
        event.push_back(string_member("sender", row.user_id));
        event.push_back(
            canonicaljson::make_member("content", canonicaljson::Value{presence_event_content(store, row, now_ms)}));
        events.push_back(canonicaljson::Value{std::move(event)});
        ++emitted;
        max_observed_stream_id = std::max(max_observed_stream_id, row.stream_id);
    }
    return events;
}

namespace
{

    // What `accept_inbound_presence` read of one EDU.
    struct InboundPresence final
    {
        // The state to store, one row for each user at most.
        std::vector<database::PersistentPresence> rows{};
        // Entries left out because a value in them is not valid.
        std::size_t refused{0U};
        // The answer to the EDU when an entry makes the whole of it invalid. `rows` holds the entries before it.
        std::optional<federation::EduDispositionResult> refusal{};
    };

    // Reads the entries of `push`, at most `max_inbound_presence_entries`. A user named more than once has the last
    // state only, so an EDU costs one row for each user however often it names them (ADR-0958).
    [[nodiscard]] auto read_inbound_presence(canonicaljson::Array const& push, std::string_view origin,
                                             std::unordered_set<std::string_view> const& interesting_users)
        -> InboundPresence
    {
        using federation::EduDispositionStatus;
        auto result = InboundPresence{};
        auto position_of_user = std::unordered_map<std::string_view, std::size_t>{};
        auto looked_at = std::size_t{0U};
        for (auto const& entry_value : push)
        {
            if (looked_at == max_inbound_presence_entries)
            {
                log_presence("presence.inbound.truncated",
                             {
                                 {"origin",  std::string{origin},                          false},
                                 {"entries", std::to_string(push.size()),                  false},
                                 {"limit",   std::to_string(max_inbound_presence_entries), false}
                },
                             observability::LogEventSeverity::warning);
                break;
            }
            ++looked_at;
            auto const* entry = std::get_if<canonicaljson::Object>(&entry_value.storage());
            if (entry == nullptr)
            {
                result.refusal = {EduDispositionStatus::rejected_invalid, "presence entry must be an object"};
                break;
            }
            auto const* user_value = find_member(*entry, "user_id");
            auto const* user_id = user_value == nullptr ? nullptr : std::get_if<std::string>(&user_value->storage());
            if (user_id == nullptr || user_id->empty() || auth::user_id_server_name(*user_id) != origin)
            {
                // A server speaks only for its own users; a claim about anyone else is a spoof.
                result.refusal = {EduDispositionStatus::rejected_invalid,
                                  "presence user_id must belong to the sending origin"};
                break;
            }
            auto const* state_value = find_member(*entry, "presence");
            auto const* state = state_value == nullptr ? nullptr : std::get_if<std::string>(&state_value->storage());
            if (state == nullptr || !presence_state_is_valid(*state))
            {
                ++result.refused;
                continue;
            }
            auto status_msg = std::string{};
            if (auto const* status_value = find_member(*entry, "status_msg"); status_value != nullptr)
            {
                auto const* text = std::get_if<std::string>(&status_value->storage());
                // The parser accepts \u0000, which no database text can hold: it would refuse every row of the EDU.
                if (text == nullptr || text->size() > max_presence_status_msg_bytes || text->contains('\0'))
                {
                    ++result.refused;
                    continue;
                }
                status_msg = *text;
            }
            if (!interesting_users.contains(*user_id))
            {
                continue;
            }
            auto row = database::PersistentPresence{};
            row.user_id = *user_id;
            row.presence = *state;
            row.status_msg = std::move(status_msg);
            if (auto const* ago_value = find_member(*entry, "last_active_ago"); ago_value != nullptr)
            {
                auto const* ago = std::get_if<std::int64_t>(&ago_value->storage());
                if (ago != nullptr && *ago >= 0)
                {
                    row.last_active_ago = *ago;
                }
            }
            if (auto const* active_value = find_member(*entry, "currently_active"); active_value != nullptr)
            {
                auto const* active = std::get_if<bool>(&active_value->storage());
                row.currently_active = active != nullptr && *active;
            }
            if (auto const [named, first] = position_of_user.try_emplace(*user_id, result.rows.size()); first)
            {
                result.rows.push_back(std::move(row));
            }
            else
            {
                result.rows[named->second] = std::move(row);
            }
        }
        return result;
    }

    // When the user of `row` was last active, in milliseconds since the Unix epoch.
    [[nodiscard]] auto presence_active_at_ms(database::PersistentPresence const& row, std::int64_t now_ms) noexcept
        -> std::int64_t
    {
        return std::max(std::int64_t{0}, now_ms - presence_last_active_ago(row, now_ms));
    }

    // Whether `reported` differs from `held` in something a client is told of. The time of the last activity moves on
    // while the state stays the same: a server that reports a user's activity again and again would otherwise cost a
    // row and wake every sync each time. It counts once it is off by `presence_activity_step_ms`, and never while the
    // user is `currently_active`, which says the same and more (ADR-0958).
    [[nodiscard]] auto presence_differs(database::PersistentPresence const& held,
                                        database::PersistentPresence const& reported, std::int64_t now_ms) -> bool
    {
        if (held.presence != reported.presence || held.status_msg != reported.status_msg ||
            held.currently_active != reported.currently_active)
        {
            return true;
        }
        if (reported.currently_active)
        {
            return false;
        }
        // From the stored row, not from what the entries since then said: small steps add up to one that counts. A time
        // before 1970 counts as 1970, so nothing here can overflow.
        auto const stored_at = held.stored_active_at_ms.value_or(presence_active_at_ms(held, now_ms));
        auto const difference = presence_active_at_ms(reported, now_ms) - stored_at;
        return difference >= presence_activity_step_ms || difference <= -presence_activity_step_ms;
    }

    // Leaves in `rows` those that change what is stored. Of the others only the time of the last activity is kept, in
    // memory, as `note_local_message_activity` does for a local user, beside the time that the stored row has.
    auto keep_presence_changes(database::PersistentStore& store, std::vector<database::PersistentPresence>& rows)
        -> void
    {
        auto const now_ms = presence_now_ms();
        std::erase_if(rows, [&store, now_ms](database::PersistentPresence const& row) {
            auto* const held = database::find_mutable_presence_state(store, row.user_id);
            if (held == nullptr || presence_differs(*held, row, now_ms))
            {
                return false;
            }
            if (!held->stored_active_at_ms.has_value())
            {
                held->stored_active_at_ms = presence_active_at_ms(*held, now_ms);
            }
            held->last_active_ago = row.last_active_ago;
            held->observed_at_ms = now_ms;
            return true;
        });
    }

} // namespace

auto accept_inbound_presence(HomeserverRuntime& runtime, std::string_view origin, std::string_view content_json)
    -> federation::EduDispositionResult
{
    using federation::EduDispositionStatus;
    if (!presence_enabled(runtime))
    {
        return {EduDispositionStatus::accepted, {}};
    }
    auto const parsed = canonicaljson::parse_lossless(std::string{content_json});
    auto const* root = parsed.error == canonicaljson::ParseError::none
                           ? std::get_if<canonicaljson::Object>(&parsed.value.storage())
                           : nullptr;
    if (root == nullptr)
    {
        return {EduDispositionStatus::rejected_invalid, "presence content must be an object"};
    }
    auto const* push_value = find_member(*root, "push");
    if (push_value == nullptr)
    {
        return {EduDispositionStatus::accepted, {}};
    }
    auto const* push = std::get_if<canonicaljson::Array>(&push_value->storage());
    if (push == nullptr)
    {
        return {EduDispositionStatus::rejected_invalid, "presence push must be a list"};
    }

    // The sink runs without runtime.mutex: presence rows, the appservice queue and the
    // memberships read below are all guarded by it.
    auto const guard = RuntimeLock{runtime.mutex};
    auto const& store = runtime.database.persistent_store;

    // Interest: users joined to a room that one of ours is joined to. One pass over each side per
    // EDU, however many entries it names.
    auto rooms_with_local_user = std::unordered_set<std::string_view>{};
    for (auto const& membership : store.memberships)
    {
        if (membership.membership == "join" && is_local_user(runtime, membership.user_id))
        {
            rooms_with_local_user.insert(membership.room_id);
        }
    }
    auto interesting_users = std::unordered_set<std::string_view>{};
    if (!push->empty())
    {
        for (auto const& membership : store.memberships)
        {
            if (membership.membership == "join" && rooms_with_local_user.contains(membership.room_id))
            {
                interesting_users.insert(membership.user_id);
            }
        }
    }

    auto entries = read_inbound_presence(*push, origin, interesting_users);
    // The entries before a spoofed one are the sender's own and are kept.
    keep_presence_changes(runtime.database.persistent_store, entries.rows);
    auto const kept = entries.rows.size();
    if (!record_presence_batch(runtime, std::move(entries.rows)))
    {
        log_presence("presence.inbound.store_failed",
                     {
                         {"origin", std::string{origin},  false},
                         {"rows",   std::to_string(kept), false}
        },
                     observability::LogEventSeverity::warning);
    }
    else if (kept != 0U && runtime.sync_notifier != nullptr)
    {
        // Only for a stored row: an EDU that changed nothing has nothing to tell a waiting sync (ADR-0958).
        runtime.sync_notifier->publish(visible_stream_position(runtime.database), store.next_sync_stream_id);
    }
    if (entries.refusal.has_value())
    {
        return *std::move(entries.refusal);
    }
    auto const refused = entries.refused;
    if (refused != 0U)
    {
        log_presence("presence.inbound.refused",
                     {
                         {"origin",  std::string{origin},     false},
                         {"refused", std::to_string(refused), false}
        },
                     observability::LogEventSeverity::warning);
        return {EduDispositionStatus::rejected_invalid, "presence entry has an invalid presence or status_msg"};
    }
    return {EduDispositionStatus::accepted, {}};
}

} // namespace merovingian::homeserver
