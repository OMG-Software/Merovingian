// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/StateEventRendering.hpp"

#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/SerializedArrayWriter.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/RedactionView.hpp"
#include "merovingian/database/StickyEventView.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/RuntimeMutex.hpp"
#include "merovingian/homeserver/StateEventRefs.hpp"
#include "merovingian/observability/LogEventSeverity.hpp"
#include "merovingian/observability/SingleLog.hpp"
#include "merovingian/observability/StructuredLogField.hpp"

#include <algorithm>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <variant>

namespace merovingian::homeserver
{
namespace
{

    [[nodiscard]] auto copied(database::PersistentStore const& store, StateEventRef const& ref) -> StoredClientEvent
    {
        auto const& event = store.events[ref.position];
        auto const* const redaction = database::applied_redaction_event(store, event.event_id);
        return {event.event_id,
                event.room_id,
                event.json,
                ref.replaces_state,
                redaction == nullptr ? std::string{} : redaction->event_id,
                redaction == nullptr ? std::string{} : redaction->json,
                database::sticky_remaining_of(store, event.event_id)};
    }

    [[nodiscard]] auto batch_at(HomeserverRuntime const& runtime, StateEventRefs const& refs, std::size_t first)
        -> std::optional<std::vector<StoredClientEvent>>
    {
        auto const lock = std::lock_guard<RuntimeMutex const>{runtime.mutex};
        return copy_state_event_batch(runtime.database.persistent_store, refs, first);
    }

} // namespace

auto copy_state_event_batch(database::PersistentStore const& store, StateEventRefs const& refs, std::size_t first)
    -> std::optional<std::vector<StoredClientEvent>>
{
    if (store.events.removals() != refs.removals())
    {
        return std::nullopt;
    }
    auto batch = std::vector<StoredClientEvent>{};
    auto bytes = std::size_t{0U};
    for (auto const& ref : refs.refs().subspan(first))
    {
        auto event = copied(store, ref);
        bytes += event.json.size() + event.redaction_json.size();
        if (!batch.empty() && (bytes > state_event_batch_bytes || batch.size() == state_event_batch_events))
        {
            break;
        }
        batch.push_back(std::move(event));
    }
    return batch;
}

auto client_event_of(StoredClientEvent const& event) -> std::optional<canonicaljson::Value>
{
    auto const parsed = canonicaljson::parse_lossless(event.json);
    auto const* const stored = parsed.error == canonicaljson::ParseError::none
                                   ? std::get_if<canonicaljson::Object>(&parsed.value.storage())
                                   : nullptr;
    if (stored == nullptr)
    {
        return std::nullopt;
    }
    auto client_event = *stored;
    // Whoever relayed the event could put anything in `unsigned`, so it is never passed on (client_event_with_id). The
    // JSON of an old room version may carry an `event_id` already, and a key must not come twice.
    std::erase_if(client_event, [](canonicaljson::ObjectMember const& member) {
        return member.key == "unsigned" || member.key == "event_id";
    });
    auto const names_room = std::ranges::any_of(client_event, [](canonicaljson::ObjectMember const& member) {
        return member.key == "room_id";
    });
    client_event.push_back(canonicaljson::make_member("event_id", canonicaljson::Value{event.event_id}));
    // Room version 12 leaves it out of the m.room.create event; a client needs it.
    if (!names_room && !event.room_id.empty())
    {
        client_event.push_back(canonicaljson::make_member("room_id", canonicaljson::Value{event.room_id}));
    }
    if (!event.replaces_state.empty())
    {
        auto unsigned_object = canonicaljson::Object{};
        unsigned_object.push_back(
            canonicaljson::make_member("replaces_state", canonicaljson::Value{event.replaces_state}));
        client_event.push_back(
            canonicaljson::make_member("unsigned", canonicaljson::Value{std::move(unsigned_object)}));
    }
    database::add_redaction_compat(client_event);
    if (!event.redaction_event_id.empty())
    {
        database::attach_redacted_because(event.redaction_event_id, event.redaction_json, client_event);
    }
    if (event.sticky_remaining_ms.has_value())
    {
        database::attach_sticky_remaining(*event.sticky_remaining_ms, client_event);
    }
    return canonicaljson::Value{std::move(client_event)};
}

auto append_state_events(HomeserverRuntime const& runtime, StateEventRefs const& refs,
                         canonicaljson::SerializedArrayWriter& events, StateEventPredicate const& wanted) -> bool
{
    auto omitted = std::size_t{0U};
    auto const count = refs.refs().size();
    for (auto done = std::size_t{0U}; done < count;)
    {
        auto const batch = batch_at(runtime, refs, done);
        if (!batch.has_value())
        {
            return false;
        }
        for (auto const& stored : *batch)
        {
            auto const event = client_event_of(stored);
            if (event.has_value() && wanted && !wanted(*event))
            {
                continue;
            }
            omitted += event.has_value() && events.append(*event) ? 0U : 1U;
        }
        done += batch->size();
    }
    if (omitted != 0U)
    {
        observability::log_diagnostic("client_server", "state_events.omitted",
                                      {
                                          {"omitted", std::to_string(omitted), false}
        },
                                      observability::LogEventSeverity::warning);
    }
    return true;
}

} // namespace merovingian::homeserver
