// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/database/MembershipProjection.hpp"
#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/database/PersistentStateEvent.hpp"
#include "merovingian/database/PersistentStateGroupStateEntry.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/PreparedStatement.hpp"
#include "merovingian/events/StateResolutionLimits.hpp"
#include "merovingian/events/StateResolutionRequest.hpp"
#include "merovingian/homeserver/CurrentStateRecompute.hpp"
#include "merovingian/homeserver/EventBookkeeping.hpp"
#include "merovingian/homeserver/NewEventBasis.hpp"
#include "merovingian/homeserver/ReceivedEvent.hpp"
#include "merovingian/homeserver/StateBeforeResult.hpp"
#include "merovingian/homeserver/StoredReceivedEvent.hpp"
#include "merovingian/homeserver/StoredWithBookkeeping.hpp"
#include "merovingian/rooms/RoomVersionPolicy.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace merovingian::config
{
struct FederationStateResolutionConfig;
}

// ADR-0064 phase B1: state bookkeeping for every stored event (local or
// federated) — state-before/state-after via delta state groups, forward
// extremities, and current state as a cache of the resolution over them.
// Shared between the inbound PDU sink (src/homeserver/LocalHttpRouter.cpp)
// and local event-creation paths (src/homeserver/RoomService.cpp); see
// docs/adr/0064-spec-conformant-pdu-ingestion-with-delta-state-groups.md.
namespace merovingian::homeserver
{

// Maps the operator's restart-required state-resolution budget to the
// resolver's typed limits. Kept in one place so every homeserver path uses
// the same policy.
[[nodiscard]] auto state_resolution_limits(config::FederationStateResolutionConfig const& config)
    -> events::StateResolutionLimits;

// Builds a store-backed events::EventLookupFn for the state-res v2
// auth-chain walk (auth difference / v12 conflicted state subgraph):
// resolves an event_id to a events::StateEventReference by parsing that
// event's stored JSON. Each call is one `EventTable::find` hash lookup
// (ADR-0215, ADR-0325): building the function costs nothing, and a lookup costs
// the event asked for, not the number of events the server stores. It reads
// `store` on every call, so the store must outlive the function.
//
// This is the one lookup every state-group-aware code path uses; the
// separate lookup that used to live in LocalHttpRouter.cpp's
// `state_conflict_resolver` was deleted in ADR-0064 phase B2 along with the
// rest of that dead plumbing.
[[nodiscard]] auto make_store_event_lookup(database::PersistentStore const& store) -> events::EventLookupFn;

// Whether the state group rests on a list of state one peer gave (/state_ids), directly or by descent (ADR-0917). The
// list proves that the signed events it names exist; it proves nothing about what is missing from it or how old an
// entry is. The mark is the group ID's prefix `sa:`, so it is on disk, in the group's own row, on both backends and in a
// worker's snapshot, with no column of its own. A group that holds a delta of a marked one counts as marked too: a
// release that does not know the mark writes such groups after a downgrade.
[[nodiscard]] auto state_group_is_asserted(database::PersistentStore const& store, std::string_view state_group_id)
    -> bool;

// State before an event = the state resolution of the states after each of
// `prev_event_ids`: with a single prev_event this is that event's own
// after-state, no resolution needed; with several it is
// events::resolve_state_v2 over their after-states. Empty `prev_event_ids`
// (valid only for a room's first event, m.room.create) resolves to the
// empty state.
// Spec: docs/matrix-v1.19-spec/server-server-api.md — "Checks performed on
// receipt of a PDU".
[[nodiscard]] auto compute_state_before(database::PersistentStore const& store, std::string_view room_id,
                                        rooms::RoomVersionPolicy const& policy,
                                        std::vector<std::string> const& prev_event_ids,
                                        events::StateResolutionLimits const& limits = {}) -> StateBeforeResult;

// The state before an event of which a prev_event has no state here and never will, because this server cannot verify
// it, or because nobody supplies it. `listed` is the state before the event as one server gave it (/state_ids).
//
// It stands in for the state after those prev_events only: it is resolved together with the states after the others,
// which this server knows, as if it were the state after one more prev_event (ADR-0956). A key it has no event for has
// the known one. So it adds events to what is known here and leaves nothing out: an event placed on the list alone
// would take the place of the extremities it cites, and a ban among them would be gone. Which of two events for one key
// stands is for state resolution to say, as between two branches of the room. With no prev_event known the result is
// the list. The result is asserted.
//
// The same as compute_state_before when every prev_event has a state: then no list is used. Not ok when that state
// cannot be computed, when the resolution is refused, or when a prev_event without a state is a forward extremity.
[[nodiscard]] auto compute_state_before_with_list(database::PersistentStore const& store, std::string_view room_id,
                                                  rooms::RoomVersionPolicy const& policy,
                                                  std::vector<std::string> const& prev_event_ids,
                                                  std::vector<database::PersistentStateGroupStateEntry> const& listed,
                                                  events::StateResolutionLimits const& limits = {})
    -> StateBeforeResult;

// The state before a stored `event`, taken from the state groups recorded for it and for its prev_events: nothing is
// parsed and nothing is resolved, so it is what a read asks (ADR-0936). An event that sets no key in its own group, a
// message or a rejected one, has its own group as the state before. For any other the own group holds all but one
// value, the one that `event` replaced. That comes from the states after its prev_events when they agree on an event
// for the key, or else from the stored result of resolving them (`sb:`, ADR-0694).
//
// nullopt when the groups do not tell that value for certain, or a group is missing. A key that no prev_event's state
// holds is such a case when there are several states: resolving them can bring in an event of their auth chains.
//
// Also nullopt, for messages and rejected events too, when the own group rests on a state that one server listed
// (`state_group_is_asserted`) and is not on the stored resolution of the event's own prev_events. The event may have
// been placed on that list, or on the state held here in its place (ADR-0918), and neither is the state before it.
[[nodiscard]] auto recorded_state_before(database::PersistentStore const& store, database::PersistentEvent const& event)
    -> std::optional<std::vector<database::PersistentStateGroupStateEntry>>;

// State after an event = the state before it, plus the event itself when it
// is a state event (state_key has a value): upserts (event_type, state_key)
// -> event_id into a copy of `state_before`. Returns `state_before`
// unchanged (copied) for a non-state event.
[[nodiscard]] auto compute_state_after(std::vector<database::PersistentStateGroupStateEntry> const& state_before,
                                       std::string_view event_id, std::string_view event_type,
                                       std::optional<std::string> const& state_key)
    -> std::vector<database::PersistentStateGroupStateEntry>;

// Lower-level primitive behind record_event_state: creates or reuses a
// state group for `state_after` chained off an EXPLICIT `parent_group_id`
// (rather than one derived from a prev_event's own recorded group), maps
// `event_id` to it, and updates the room's forward extremities from
// `prev_event_ids_for_extremities` (those ids drop out, `event_id` becomes
// the new tip) — but only when `accepted` is true. Used directly by the
// federated-join seeding path (RoomService.cpp), where the join event's
// "before" state is a synthetic snapshot built from the send_join response
// rather than any single prev_event's own recorded group.
//
// ADR-0064 phase B2: `accepted` distinguishes a normally-accepted event
// (the default, `true`) from a rejected or soft-failed one (`false`).
// database::update_forward_extremities is a no-op when `accepted` is false
// — per spec "Rejection"/"Soft failure", a rejected or soft-failed event is
// never added to the room's forward extremities, and its prev_events stay
// extremities in its place. The state group itself is still created/reused
// and the event is still mapped to it, since rejected and soft-failed
// events are both stored and (for soft-failed events) still take part in
// state resolution when a later event references them.
//
// `asserted` says that `state_after` rests on a state one peer listed: the group is then a marked one of its own, never
// an unmarked group that happens to hold the same state (ADR-0917). An event that already has a group with this state
// and mark keeps it.
//
// Returns the state group id, or nullopt on a backend failure.
[[nodiscard]] auto record_event_state_with_parent(
    database::PersistentStore& store, std::string_view room_id, std::string_view event_id,
    std::vector<std::string> const& prev_event_ids_for_extremities, std::optional<std::string> const& parent_group_id,
    std::vector<database::PersistentStateGroupStateEntry> const& state_after, bool accepted = true,
    bool asserted = false) -> std::optional<std::string>;

// Records an event's post-state: creates or reuses a state group for
// `state_after` — chained off `prev_event_ids.front()`'s own state group as
// the delta parent when `prev_event_ids` is non-empty, so unchanged state
// reuses that group (see database::create_or_reuse_state_group) — maps
// `event_id` to the resulting group, and — when `accepted` is true (the
// default) — updates the room's forward extremities (`prev_event_ids` drop
// out, `event_id` becomes the new tip). See record_event_state_with_parent
// for what `accepted = false` means (ADR-0064 phase B2: a rejected or
// soft-failed event). Callers pass `state_before` (unchanged) as
// `state_after` for a rejected event (spec: "state...calculated as normal,
// except not updating with the rejected event"), and the normally-computed
// `compute_state_after` result for a soft-failed one (spec: soft-failed
// events "participate in state resolution as normal").
// Returns the state group id, or nullopt on a backend failure.
[[nodiscard]] auto record_event_state(database::PersistentStore& store, std::string_view room_id,
                                      std::string_view event_id, std::vector<std::string> const& prev_event_ids,
                                      std::vector<database::PersistentStateGroupStateEntry> const& state_after,
                                      bool accepted = true) -> std::optional<std::string>;

// The same, for an event whose state before is `state_before` (what compute_state_before gave for `prev_event_ids`).
// The state before is kept as a group of its own and is the delta parent of `state_after`: a group the result already
// names, or, after a fresh resolution, one stored now (`sb:<event_id>`, chained off a resolved group that holds no key
// the resolution dropped where there is one) and remembered for those groups (ADR-0694). A rejected or non-state event
// therefore adds no rows, and a later event naming the same groups neither resolves nor stores them again. The groups
// are marked when `state_before` is asserted.
[[nodiscard]] auto record_event_state(database::PersistentStore& store, std::string_view room_id,
                                      std::string_view event_id, std::vector<std::string> const& prev_event_ids,
                                      StateBeforeResult const& state_before,
                                      std::vector<database::PersistentStateGroupStateEntry> const& state_after,
                                      bool accepted = true) -> std::optional<std::string>;

// The state to judge and place `event` on when a state one peer listed cannot be trusted to deny it (ADR-0918): the
// room's current state, with the memberships and power levels of `event`'s own auth chain that are newer than it holds
// and that the auth rules allow there (events::newer_facts_of_auth_chain). It holds nothing of the list, and everything
// the hash-linked chain can say for the event. The result is asserted: it stands in for a state this server cannot
// compute. Every other key, the join rules among them, has the value held here and no other.
//
// nullopt, and the event is not to be allowed on it, when the state holds an event for `event`'s own key that is newer
// than `event`, or that may be: one only a list named, under a key whose events do not name the one they replace.
[[nodiscard]] auto held_state_with_newer_facts(database::PersistentStore const& store, std::string_view room_id,
                                               rooms::RoomVersionPolicy const& policy, canonicaljson::Value const& event,
                                               std::string const& event_id,
                                               std::vector<std::string> const& auth_event_ids)
    -> std::optional<StateBeforeResult>;

// `held` with the events a listed state has for the keys `event` is judged on, except those that are older for certain:
// a membership or power-levels event the held one descends from. Two events of which neither descends from the other
// are not ordered, and the events of other keys never tell (events::names_what_it_replaces). `event` must be allowed on
// this too, before `held` may stand in for the list: what denied it there may be a fact, such as a ban, that `held`
// does not know. It is no state of the room, and nothing is ever placed on it.
[[nodiscard]] auto with_listed_auth_events(database::PersistentStore const& store,
                                           rooms::RoomVersionPolicy const& policy, canonicaljson::Value const& event,
                                           std::vector<database::PersistentStateGroupStateEntry> const& listed,
                                           std::vector<database::PersistentStateGroupStateEntry> held)
    -> std::vector<database::PersistentStateGroupStateEntry>;

// Recomputes the room's current state as the state resolution over its
// forward extremities' after-states (one extremity: that state directly, no
// resolution needed), diffs it against the cached `current_state`, and
// writes only the (event_type, state_key) entries that changed, through
// database::prepare_current_state, so `state_transitions`
// (unsigned.replaces_state) and every existing sync-detection path stay
// correct. All of them, the removals and the memberships are ONE transaction,
// however many keys change (ADR-0952): what one event of a remote server
// changes must not cost a commit for each key while runtime.mutex is held.
//
// A key the resolution does not hold is removed (ADR-0615), unless its row's event has no state group and no tip's
// state names it: such a row was written outside the graph (an outlier invite or leave). A membership row follows a
// member key removed or changed here, stamped at least `causing_stream_ordering`; `membership_changes` lists what
// changed.
//
// An empty extremity set has nothing to resolve and is `resolved`. Extremities held in one state
// group are one state. A missing state group on an extremity, more distinct states than
// `limits.max_state_groups`, the state budget or a resolution that fails closed is `refused`
// (F-49, ADR-0375): current_state is left as it is and a warning names the room and the reason.
// That is reachable from the network (a member's many profile-change forks, a large room's
// state budget), so a caller must not read it as success: until the next recomputation resolves,
// current state is the cache it was plus each accepted event's own row. `write_failed` is a
// backend write failure.
//
// While the room's distinct state groups are the ones last resolved, the remembered result is
// applied instead of resolving again (ADR-0600); the diff and the writes below it are the same.
// The caller holds runtime.mutex, as the memo has no lock of its own.
[[nodiscard]] auto recompute_current_state(database::PersistentStore& store, std::string_view room_id,
                                           rooms::RoomVersionPolicy const& policy,
                                           events::StateResolutionLimits const& limits = {},
                                           std::uint64_t causing_stream_ordering = 0U) -> CurrentStateRecompute;

// Whether an accepted event that adds NO state (a message, a receipt-less event: no state_key) with
// these prev_events may become one of `room_id`'s forward extremities without taking their
// number past `limits.max_state_groups` (F-49, ADR-0374). An event that cites a current
// extremity replaces it and never grows the set, so it is always allowed; one that cites only
// older events adds a tip, and past the limit it is refused. The caller still stores, delivers
// and places such an event by its own prev_events; it only does not make it a tip. A local event
// retires the tips it cites, so it does not ask. recompute_current_state resolves extremities that
// share a state group as one state, so the tips this bounds cost resolution nothing.
[[nodiscard]] auto forward_extremities_stay_bounded(database::PersistentStore const& store, std::string_view room_id,
                                                    std::vector<std::string> const& prev_event_ids,
                                                    events::StateResolutionLimits const& limits) -> bool;

// Whether an accepted inbound event may become one of `room_id`'s forward extremities (ADR-0602, refining
// ADR-0374). One that cites a current tip replaces it and always may. Otherwise it may while the server of
// `sender_user_id` holds fewer than `limits.max_state_tips_per_server` of the room's tips, and a message also while the
// room holds fewer than `limits.max_state_groups`. Past its server's cap a message may still become a tip if its one
// prev_event's state group is held by a tip, since it then adds no state to resolve. A server is only ever charged for
// its own events, so a ban or a demotion from an honest server is unaffected by another server's forks.
//
// An event refused here is stored, delivered and given its state group, but writes no `current_state` row and no
// membership: nothing would ever reconcile either, since no tip holds its state.
[[nodiscard]] auto event_may_become_forward_extremity(database::PersistentStore const& store, std::string_view room_id,
                                                      std::string_view sender_user_id,
                                                      std::vector<std::string> const& prev_event_ids,
                                                      bool is_state_event, events::StateResolutionLimits const& limits)
    -> bool;

// ---- Local event-creation choke point (ADR-0064 phase B1, continued) ----
//
// Every locally created event MUST go through forward_extremities_for_new_event
// (to choose prev_events) and then store_local_event (to persist it) —
// never database::store_event_with_state directly. A source-tree guard
// test (tests/unit/test_store_event_choke_point.cpp) fails the build if a
// src/ file other than this module and src/database/ calls it, so a future
// local path cannot silently bypass bookkeeping the way send_event and
// persist_composed_event previously did.

// Returns the prev_events a NEW local event should declare: the room's
// current forward extremities, capped at events::max_prev_events_per_event
// (spec: "Must contain less than or equal to 20 events") by keeping the
// highest-depth extremities when there are more. Call this before composing
// and signing a new event, since prev_events is itself a signed field.
[[nodiscard]] auto forward_extremities_for_new_event(database::PersistentStore const& store, std::string_view room_id)
    -> std::vector<std::string>;

// The depth of an event built on `prev_event_ids`. Spec (rooms/v11.md, `depth`): "The maximum depth
// of the prev_events, plus one", and "If the room's depth is already at the limit, the depth must be
// set to the limit." ADR-0314: only the events it is built on count, never every row of the room,
// because a rejected row keeps whatever depth its sender chose.
[[nodiscard]] auto depth_after_prev_events(database::PersistentStore const& store,
                                           std::vector<std::string> const& prev_event_ids) -> std::uint64_t;

// Chooses the prev_events of a NEW local event and computes the state before
// it. Normally that is forward_extremities_for_new_event and the resolution of
// their states. When that resolution fails (an extremity with no recorded
// state, a missing auth-chain event, the state-resolution budget), it logs a
// warning and falls back to the newest extremity, by this server's stream
// order, whose state can be read alone, as the one prev_event, retiring every
// other extremity (ADR-0225). The state before a fallback event is the room's
// cached current_state, NOT that extremity's own after-state (F-40, ADR-0373):
// a retired tip may carry a ban or demotion the cited fork lacks, and current
// state still holds it. A room with no current_state row (degenerate) uses the
// extremity's state. `ok` is false, with a warning logged, only when no
// extremity has a readable state. Call it under runtime.mutex, before composing and signing
// the event, and hand the result to store_local_event under the same hold.
[[nodiscard]] auto basis_for_new_event(database::PersistentStore const& store, std::string_view room_id,
                                       rooms::RoomVersionPolicy const& policy,
                                       events::StateResolutionLimits const& limits = {}) -> NewEventBasis;

// Stores an event this server places itself (a local event, or the join event
// of a federated join) with all of its bookkeeping in ONE transaction
// (ADR-0228): the event and its current_state row, `membership` (DB-4), its
// after-state group, its mapping to that group, the forward-extremity change,
// and whatever the resolution of the resulting extremities changes in current
// state. Nothing is written unless all of it is, so a refusal leaves no event,
// membership, group or tip behind. When the extremities cannot be resolved the event is still
// stored, current state is left to its own row, and the result says so (`resolution_refused`).
// Call it under runtime.mutex.
[[nodiscard]] auto store_event_with_bookkeeping(
    database::PersistentStore& store, rooms::RoomVersionPolicy const& policy, database::PersistentEvent event,
    std::optional<database::PersistentStateEvent> state, std::optional<database::MembershipProjection> membership,
    EventBookkeeping const& bookkeeping, events::StateResolutionLimits const& limits = {}) -> StoredWithBookkeeping;

// Commits prepared statements and says whether that worked. `writes_shared_rows` says whether one of them writes a row
// that a local send writes too. Only without one may the caller let go of runtime.mutex meanwhile (ADR-0696).
using CommitReceivedEventFn =
    std::function<bool(std::vector<database::PreparedStatement> const& statements, bool writes_shared_rows)>;

// Stores an event of another server, already judged, with all of its bookkeeping in ONE transaction (ADR-0952): the
// event, or the new status of one that is stored already, its current-state row and membership, the groups of the state
// before and after it, its mapping, the forward-extremity change and what the resolution of the resulting extremities
// changes in current state. Nothing is written unless all of it is: an accepted event always has its state group and
// its place among the extremities, so no later resolution of the room can undo it. Memory changes after the commit.
//
// When the extremities cannot be resolved (F-49) the event is stored all the same with its own row, as in
// recompute_current_state.
//
// Call it under runtime.mutex. `commit` may release that mutex, as described above, and must hold it again when it
// returns. The room must then be kept from another received event by its stripe; a local send may come in between, and
// current state is then recomputed on what it left.
[[nodiscard]] auto store_received_event(database::PersistentStore& store, rooms::RoomVersionPolicy const& policy,
                                        ReceivedEvent received, events::StateResolutionLimits const& limits,
                                        std::uint64_t causing_stream_ordering, CommitReceivedEventFn const& commit)
    -> StoredReceivedEvent;

// Stores a locally created, already-composed-and-signed `event` (and its
// `state` row, if it is a state event) and performs the same bookkeeping
// homeserver::ingest_pdu_event runs for inbound PDUs: stores the event via
// database::store_event_with_state, records its after-state group (from
// `basis.state_before`) and forward-extremity update (`basis.prev_event_ids`
// and `basis.retired_extremities` drop out), and recomputes current_state.
// `event.prev_event_ids` must be `basis.prev_event_ids`, which the caller
// signed into the event.
//
// Unlike ingest_pdu_event, every failure here is a HARD failure (returns
// false, with a warning naming the step): a local event has not yet been told
// "success" to any client or peer by the time this runs, so it is safe — and
// preferable — to fail the whole request rather than leave the store with an
// event whose bookkeeping is broken. A basis that is not `ok` stores nothing,
// and the rest commits in one transaction (store_event_with_bookkeeping).
//
// Local events are authorised by the caller's own checks
// (events::authorize_event_against_auth_events, already run during
// composition); this function does not re-authorise.
//
// DB-4: `membership`, for an m.room.member event, is committed in the same
// transaction as the event and its current_state row (see
// database::MembershipProjection).
[[nodiscard]] auto store_local_event(database::PersistentStore& store, rooms::RoomVersionPolicy const& policy,
                                     database::PersistentEvent event,
                                     std::optional<database::PersistentStateEvent> state, NewEventBasis const& basis,
                                     events::StateResolutionLimits const& limits = {},
                                     std::optional<database::MembershipProjection> membership = std::nullopt) -> bool;

} // namespace merovingian::homeserver
