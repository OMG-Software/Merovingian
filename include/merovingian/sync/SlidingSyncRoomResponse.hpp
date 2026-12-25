// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/homeserver/StateEventRefs.hpp"
#include "merovingian/sync/SlidingSyncHero.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <unordered_set>
#include <vector>

namespace merovingian::sync
{

// MSC4186 §rooms[roomId] — per-room data included in the response.
struct SlidingSyncRoomResponse final
{
    std::optional<std::string> name{};
    std::optional<std::string> avatar{};
    // MSC4186 `name` / `avatar` `null`: an incremental response for a room whose name or avatar was removed.
    bool name_removed{false};
    bool avatar_removed{false};
    // The stream orderings of the room's current `m.room.name` and `m.room.avatar` events, none without one. Not sent:
    // the handler keeps them per connection, so a room whose name or avatar changed is sent again even when nothing
    // else of it changed (a `timeline_limit` of 0 and no matching `required_state`), and a removal reaches the client.
    std::optional<std::uint64_t> name_event_ordering{};
    std::optional<std::uint64_t> avatar_event_ordering{};
    // MSC4186 `bump_stamp`: the stream ordering of the room's last "proper" activity, or for a room the user is not
    // joined to the ordering of their membership; omitted when unchanged since the room was last sent (ADR-0865).
    std::optional<std::uint64_t> bump_stamp{};
    // MSC4186 `membership`: the user's current membership in the room.
    std::optional<std::string> membership{};
    // MSC4186 `lists`: the names of the lists whose window holds the room; empty for a subscription only.
    std::vector<std::string> lists{};
    // True the first time this room appears in a response for this connection.
    bool initial{false};
    bool is_dm{false};
    std::optional<std::uint64_t> joined_count{};
    std::optional<std::uint64_t> invited_count{};
    std::optional<std::uint64_t> notification_count{};
    std::optional<std::uint64_t> highlight_count{};
    // Number of trailing timeline events newer than the connection's last send of the room; 0 for
    // a room's first send, whose events are all historical to the connection.
    std::uint64_t num_live{0U};
    // MSC4186 `limited`: older events exist that the timeline does not hold, so the client must
    // paginate (`prev_batch`) to show them. Serialised only when true ("Absence means false").
    bool limited{false};
    // The walk for the timeline ended at its budget and the client asked for a timeline, so events may be left out.
    // Not sent: the handler includes such a room although nothing else of it changed, as the connection does not look
    // below this response again (ADR-0977).
    bool timeline_cut{false};
    // MSC4186 `prev_batch`: the `from` for /rooms/{roomId}/messages?dir=b that returns the events
    // just before the timeline — a plain stream ordering, as /v3/sync's prev_batch.
    std::optional<std::string> prev_batch{};
    // MSC4186 `expanded_timeline`: the timeline resends events from before the connection's last
    // send of the room because the timeline_limit grew. Serialised only when true.
    bool expanded_timeline{false};
    // origin_server_ts of the most recent event; 0 if unknown.
    std::uint64_t timestamp{0U};
    std::vector<SlidingSyncHero> heroes{};
    // The state events matching required_state, written into the answer without runtime.mutex (ADR-0936). They carry
    // none of the viewer's own `unsigned` members: those need the store, and a client looks for them in the timeline.
    homeserver::StateEventRefs required_state{};
    // Pre-serialised timeline event JSON objects (chronological order).
    std::vector<std::string> timeline_json{};
    // Set for a room the user has not joined (invite, knock, rejected invite) in place of every joined-room field: a
    // pre-serialised JSON array of stripped state events, emitted as MSC4186's `stripped_state` and, for clients of the
    // earlier drafts, `invite_state` (ADR-0865).
    std::optional<std::string> invite_state_json{};
    // User IDs whose m.room.member event was included in required_state
    // because required_state named ["m.room.member","$LAZY"] and that user is
    // relevant to this response (sent or is the subject of a timeline event
    // returned this call). Server-internal bookkeeping only — never
    // serialised to the client. The caller merges this into the connection's
    // committed lazy_members_sent[room_id] so a later response for the same
    // member doesn't bypass the delta floor again.
    std::unordered_set<std::string> lazy_members_included{};
    // Server-internal, never serialised. Whether the room's combined required_state named
    // ["m.room.member","$LAZY"], and the users whose m.room.member event required_state holds, whatever pair
    // matched it. `add_sticky_sender_members` reads both (MSC4480).
    bool lazy_load_members{false};
    std::unordered_set<std::string> required_state_members{};
};

} // namespace merovingian::sync
