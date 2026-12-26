// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/LocalHttpRouter.hpp"

#include "merovingian/auth/Identity.hpp"
#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/core/QueryParams.hpp"
#include "merovingian/core/SecretBuffer.hpp"
#include "merovingian/core/Utf8.hpp"
#include "merovingian/crypto/Ed25519Keypair.hpp"
#include "merovingian/database/ExaminedRows.hpp"
#include "merovingian/database/MembershipProjection.hpp"
#include "merovingian/database/PersistentDeferredPdu.hpp"
#include "merovingian/database/PersistentDeviceKey.hpp"
#include "merovingian/database/PersistentDeviceListChange.hpp"
#include "merovingian/database/PersistentInvite.hpp"
#include "merovingian/database/PersistentMembership.hpp"
#include "merovingian/database/PersistentReceipt.hpp"
#include "merovingian/database/PersistentRoom.hpp"
#include "merovingian/database/PersistentServerSigningKey.hpp"
#include "merovingian/database/PersistentStateEvent.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/PersistentToDeviceMessage.hpp"
#include "merovingian/database/PersistentUser.hpp"
#include "merovingian/database/StickyEventView.hpp"
#include "merovingian/events/AuthEventMap.hpp"
#include "merovingian/events/AuthEventSlots.hpp"
#include "merovingian/events/Authorization.hpp"
#include "merovingian/events/Event.hpp"
#include "merovingian/events/EventId.hpp"
#include "merovingian/events/EventSigner.hpp"
#include "merovingian/events/Limits.hpp"
#include "merovingian/events/MemberJoinSender.hpp"
#include "merovingian/events/Redaction.hpp"
#include "merovingian/events/UnsignedData.hpp"
#include "merovingian/federation/EduDispositionResult.hpp"
#include "merovingian/federation/EduDispositionStatus.hpp"
#include "merovingian/federation/EduIdempotenceWindow.hpp"
#include "merovingian/federation/EduType.hpp"
#include "merovingian/federation/EventQuery.hpp"
#include "merovingian/federation/FederationDirectory.hpp"
#include "merovingian/federation/FederationKeyRecord.hpp"
#include "merovingian/federation/FederationProfile.hpp"
#include "merovingian/federation/FederationRemoteRuntime.hpp"
#include "merovingian/federation/FederationResponse.hpp"
#include "merovingian/federation/FederationThumbnailQuery.hpp"
#include "merovingian/federation/InboundEduEnvelope.hpp"
#include "merovingian/federation/InboundIngestion.hpp"
#include "merovingian/federation/InboundPduEnvelope.hpp"
#include "merovingian/federation/InboundRequest.hpp"
#include "merovingian/federation/KeyMirrorRefresh.hpp"
#include "merovingian/federation/KeyQuery.hpp"
#include "merovingian/federation/OutboundTransactionSupport.hpp"
#include "merovingian/federation/PduIngestionResult.hpp"
#include "merovingian/federation/PduIngestionStatus.hpp"
#include "merovingian/federation/RecoveryKeyQueue.hpp"
#include "merovingian/federation/RemoteDeviceListOutcome.hpp"
#include "merovingian/federation/RemoteKeyCache.hpp"
#include "merovingian/federation/Security.hpp"
#include "merovingian/federation/ServerAcl.hpp"
#include "merovingian/federation/ServerAclBudget.hpp"
#include "merovingian/federation/ServerDiscovery.hpp"
#include "merovingian/federation/SignedFederationRequest.hpp"
#include "merovingian/homeserver/AdminAuthResult.hpp"
#include "merovingian/homeserver/AdminSecondFactor.hpp"
#include "merovingian/homeserver/AppserviceDelivery.hpp"
#include "merovingian/homeserver/AppserviceEphemeral.hpp"
#include "merovingian/homeserver/AuthService.hpp"
#include "merovingian/homeserver/ClientServerClock.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/DeferredPduRetry.hpp"
#include "merovingian/homeserver/FederationRequestRouting.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/InvitePermission.hpp"
#include "merovingian/homeserver/KeyServerCache.hpp"
#include "merovingian/homeserver/LiveKitTokenService.hpp"
#include "merovingian/homeserver/LocalDatabase.hpp"
#include "merovingian/homeserver/LocalHttpRequest.hpp"
#include "merovingian/homeserver/LocalHttpResponse.hpp"
#include "merovingian/homeserver/LocalRoom.hpp"
#include "merovingian/homeserver/LocalUser.hpp"
#include "merovingian/homeserver/MediaService.hpp"
#include "merovingian/homeserver/OperationResult.hpp"
#include "merovingian/homeserver/OperatorAdmin.hpp"
#include "merovingian/homeserver/PduRecoveryPermit.hpp"
#include "merovingian/homeserver/PduRecoveryScope.hpp"
#include "merovingian/homeserver/PduRetention.hpp"
#include "merovingian/homeserver/PresenceService.hpp"
#include "merovingian/homeserver/PublicRooms.hpp"
#include "merovingian/homeserver/PublishedStreamOrdering.hpp"
#include "merovingian/homeserver/ReceivedEvent.hpp"
#include "merovingian/homeserver/ReceivedEventOutcome.hpp"
#include "merovingian/homeserver/RemoteInviteEnding.hpp"
#include "merovingian/homeserver/RemoteMediaRequestContext.hpp"
#include "merovingian/homeserver/RequestLockScope.hpp"
#include "merovingian/homeserver/RestrictedJoin.hpp"
#include "merovingian/homeserver/RestrictedJoinVerdict.hpp"
#include "merovingian/homeserver/RoomResidency.hpp"
#include "merovingian/homeserver/RoomService.hpp"
#include "merovingian/homeserver/RuntimeLockRelease.hpp"
#include "merovingian/homeserver/RuntimeSigningKeyStore.hpp"
#include "merovingian/homeserver/SendJoinAnswer.hpp"
#include "merovingian/homeserver/SendJoinAnswerEvents.hpp"
#include "merovingian/homeserver/SendJoinAnswerPlan.hpp"
#include "merovingian/homeserver/SpaceHierarchy.hpp"
#include "merovingian/homeserver/StateBookkeeping.hpp"
#include "merovingian/homeserver/StickyEventPush.hpp"
#include "merovingian/homeserver/StickyEventRecording.hpp"
#include "merovingian/homeserver/StoredReceivedEvent.hpp"
#include "merovingian/homeserver/StoredRoomVersion.hpp"
#include "merovingian/homeserver/ToDeviceDeliveryBudget.hpp"
#include "merovingian/homeserver/UnfinishedEvents.hpp"
#include "merovingian/http/ClientAddress.hpp"
#include "merovingian/media/LocalMediaDownloadResult.hpp"
#include "merovingian/media/LocalMediaRepository.hpp"
#include "merovingian/media/MediaIdSupport.hpp"
#include "merovingian/observability/AdminOperation.hpp"
#include "merovingian/observability/AuditCategory.hpp"
#include "merovingian/observability/CorrelationContext.hpp"
#include "merovingian/observability/CorrelationScope.hpp"
#include "merovingian/observability/LogEventSeverity.hpp"
#include "merovingian/observability/Observability.hpp"
#include "merovingian/observability/SingleLog.hpp"
#include "merovingian/observability/StructuredLogField.hpp"
#include "merovingian/rooms/RoomVersionPolicy.hpp"
#include "merovingian/trust_safety/PolicyEngine.hpp"
#include "merovingian/trust_safety/PolicySurface.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <functional>
#include <iterator>
#include <limits>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace merovingian::homeserver
{

// Forward declaration — the definition lives outside the anonymous namespace so
// it can be exported in the header, but it is called from lambdas inside it.
[[nodiscard]] auto ingest_pdu_event(HomeserverRuntime& runtime, federation::InboundPduEnvelope const& envelope)
    -> federation::PduIngestionResult;

// Forward declaration — lives in src/homeserver/RoomService.cpp and is reused
// here for ADR-0064 phase C outbound backfill request signing.
[[nodiscard]] auto find_active_server_signing_key(HomeserverRuntime const& runtime)
    -> std::optional<database::PersistentServerSigningKey>;

namespace
{

    // A function of its own: in the lambdas that store an event, the log line would name their call operator.
    auto log_event_not_stored(std::string const& message) -> void
    {
        LOG_WARNING(message);
    }

    auto log_diagnostic(std::string_view event, std::vector<observability::StructuredLogField> fields,
                        observability::LogEventSeverity severity = observability::LogEventSeverity::debug) -> void
    {
        if (auto const* correlation = observability::current_correlation_context(); correlation != nullptr)
        {
            fields = observability::with_correlation_fields(*correlation, std::move(fields));
        }
        observability::log_diagnostic("local_router", event, fields, severity);
    }

    [[nodiscard]] auto traceparent(observability::CorrelationContext const& correlation) -> std::string
    {
        return "00-" + correlation.trace_id + '-' + correlation.span_id + "-01";
    }

    [[nodiscard]] auto observability_headers(observability::CorrelationContext const& correlation,
                                             std::string_view content_type)
        -> std::vector<std::pair<std::string, std::string>>
    {
        return {
            {"Content-Type",             std::string{content_type}},
            {"X-Merovingian-Request-Id", correlation.request_id   },
            {"Traceparent",              traceparent(correlation) },
        };
    }

    // Forward declarations: both are defined later in this anonymous
    // namespace (string_member alongside content_membership;
    // object_member_as_object alongside the local-router query helpers) but
    // are needed by the auth_events-selection machinery below.
    [[nodiscard]] auto string_member(canonicaljson::Object const& object, std::string_view key) noexcept
        -> std::string const*;
    [[nodiscard]] auto object_member_as_object(canonicaljson::Object const& object, std::string_view key)
        -> canonicaljson::Object const*;

    // Builds the auth-event map for an inbound federated PDU from an
    // arbitrary flat state snapshot (current state, the state before an
    // event, or the set of events an event itself names as auth_events —
    // ADR-0064 phase B2 needs all three). Mirrors the same logic used in
    // RoomService.cpp for locally-created events so all paths apply
    // identical auth rules.
    // Spec: SS API §authorization-rules — receivers MUST check auth before persisting.
    //
    // `authorising_user` is a join's content.join_authorised_via_users_server
    // (join_authorising_user below); its m.room.member event is selected into
    // authorising_user_member, as "Auth events selection" says and as state
    // resolution does. Without it the restricted branch of the auth rules
    // (rule 4.3.5.2) refuses every join by a non-member. The authorising
    // server's signature is verified before any of this, on every ingestion
    // path (ADR-0171); this map only lets the membership and power checks run.
    [[nodiscard]] auto build_auth_event_map_from_entries(
        database::PersistentStore const& store, std::vector<database::PersistentStateGroupStateEntry> const& entries,
        std::string_view sender, std::string_view target_state_key, std::string_view event_type,
        std::string_view third_party_invite_token = {}, std::string_view authorising_user = {}) -> events::AuthEventMap
    {
        auto load = [&](std::string_view event_id) -> canonicaljson::Value {
            auto const evt = store.events.find(event_id);
            if (evt == store.events.end())
            {
                return {};
            }
            auto const parsed = canonicaljson::parse_lossless(evt->json);
            return parsed.error == canonicaljson::ParseError::none ? parsed.value : canonicaljson::Value{};
        };

        auto result = events::AuthEventMap{};
        auto const slots =
            events::AuthEventSlots{sender, target_state_key, event_type, third_party_invite_token, authorising_user};
        for (auto const& entry : entries)
        {
            events::fill_auth_event_slot(result, slots, entry.event_type, entry.state_key, entry.event_id, load);
        }
        return result;
    }

    // `event` without any signature filed under `server_name`. Before this
    // server co-signs a restricted join (R04, ADR-0185) it drops whatever the
    // joining server put under its name: the signatures object is covered by
    // no signature, so such entries are unverified, and this server's
    // signature on the event is only the one it adds itself.
    [[nodiscard]] auto without_signatures_of(canonicaljson::Value const& event, std::string_view server_name)
        -> canonicaljson::Value
    {
        auto const* object = std::get_if<canonicaljson::Object>(&event.storage());
        if (object == nullptr)
        {
            return event;
        }
        auto copy = canonicaljson::Object{};
        copy.reserve(object->size());
        for (auto const& member : *object)
        {
            auto const* signatures =
                member.key == "signatures" ? std::get_if<canonicaljson::Object>(&member.value->storage()) : nullptr;
            if (signatures == nullptr)
            {
                copy.push_back(canonicaljson::make_member(member.key, *member.value));
                continue;
            }
            auto kept = canonicaljson::Object{};
            for (auto const& entry : *signatures)
            {
                if (entry.key != server_name)
                {
                    kept.push_back(canonicaljson::make_member(entry.key, *entry.value));
                }
            }
            copy.push_back(canonicaljson::make_member(member.key, canonicaljson::Value{std::move(kept)}));
        }
        return canonicaljson::Value{std::move(copy)};
    }

    // Every (room_id-scoped) row of store.state as flat state-group-style
    // entries, so the current-state auth map (ADR-0064 phase B2 step 6) can
    // share build_auth_event_map_from_entries with the state-before (step 5)
    // and auth_events (step 4) maps below.
    [[nodiscard]] auto state_entries_for_room(database::PersistentStore const& store, std::string_view room_id)
        -> std::vector<database::PersistentStateGroupStateEntry>
    {
        auto entries = std::vector<database::PersistentStateGroupStateEntry>{};
        database::for_each_room_state_row(store, room_id, [&entries](database::PersistentStateEvent const& state) {
            entries.push_back({{}, state.event_type, state.state_key, state.event_id});
        });
        return entries;
    }

    // Builds the auth-event map for an inbound federated PDU from the room's
    // currently resolved state (ADR-0064 phase B2 step 6, the soft-fail
    // check).
    [[nodiscard]] auto build_pdu_auth_event_map(database::PersistentStore const& store, std::string_view room_id,
                                                std::string_view sender, std::string_view target_state_key,
                                                std::string_view event_type,
                                                std::string_view third_party_invite_token = {},
                                                std::string_view authorising_user = {}) -> events::AuthEventMap
    {
        return build_auth_event_map_from_entries(store, state_entries_for_room(store, room_id), sender,
                                                 target_state_key, event_type, third_party_invite_token,
                                                 authorising_user);
    }

    // Resolves the events a PDU names in `auth_event_ids` to flat state
    // entries (type/state_key/event_id), skipping any id this store has no
    // event for — the caller (validate_auth_events_selection) treats an
    // unresolvable id as its own failure mode before this is used to build
    // an auth map, so silently dropping it here is safe: the map is only
    // ever built after selection has already succeeded.
    [[nodiscard]] auto state_entries_from_named_events(database::PersistentStore const& store,
                                                       std::vector<std::string> const& auth_event_ids)
        -> std::vector<database::PersistentStateGroupStateEntry>
    {
        auto entries = std::vector<database::PersistentStateGroupStateEntry>{};
        entries.reserve(auth_event_ids.size());
        for (auto const& id : auth_event_ids)
        {
            auto const it = store.events.find(id);
            if (it == store.events.end())
            {
                continue;
            }
            auto const parsed = canonicaljson::parse_lossless(it->json);
            auto const* obj = parsed.error == canonicaljson::ParseError::none
                                  ? std::get_if<canonicaljson::Object>(&parsed.value.storage())
                                  : nullptr;
            auto const* type = obj != nullptr ? string_member(*obj, "type") : nullptr;
            if (type == nullptr)
            {
                continue;
            }
            // An event with no state_key is not room state, so it fills no slot of the auth map.
            auto const* state_key = string_member(*obj, "state_key");
            if (state_key == nullptr)
            {
                continue;
            }
            entries.push_back({{}, *type, *state_key, id});
        }
        return entries;
    }

    // Result of validate_auth_events_selection (ADR-0064 phase B2, spec
    // "Auth events selection").
    enum class AuthEventsSelectionCheck : std::uint8_t
    {
        ok,
        // An auth_event_id names no event this store has — cannot be
        // verified yet. Per this project's B2 scope, treated the same as a
        // missing prev_event: not a rejection, the transaction still
        // succeeds, and a later phase is expected to fetch the gap.
        unresolvable,
        // A named auth_event_id resolves to an actual event, but it is not
        // one of the spec-permitted (type, state_key) selections for this
        // PDU, or it duplicates an earlier entry's (type, state_key), or it
        // belongs to a different room. Any of these is a rejection.
        disallowed,
    };

    // Spec: server-server-api.md — "Auth events selection". Validates that
    // every event `auth_event_ids` names is a permitted selection for this
    // PDU: the correct (type, state_key), no duplicates, and from the same
    // room. ADR-0064 phase B2 step 4.
    // Returns the parsed m.room.create event recorded in a room's state, or a
    // null value when the room has none. Room v12 (MSC4291) makes the create
    // event implicit in the room ID and forbids naming it in auth_events, so
    // both receipt paths must fill the auth map's create slot from the room's
    // own state rather than from the event's named auth_events.
    [[nodiscard]] auto create_event_json_for_room(database::PersistentStore const& store, std::string_view room_id)
        -> canonicaljson::Value
    {
        for (auto const& state : store.state)
        {
            if (state.room_id != room_id || state.event_type != "m.room.create" || !state.state_key.empty())
            {
                continue;
            }
            for (auto const& evt : store.events.with_id(state.event_id))
            {
                auto const parsed = canonicaljson::parse_lossless(evt.json);
                return parsed.error == canonicaljson::ParseError::none ? parsed.value : canonicaljson::Value{};
            }
            break;
        }
        return {};
    }

    // Fills an auth map's create slot from the room's recorded create event
    // when it is missing. Only for maps built from ROOM STATE (the state
    // before an event, and the current state): the create event is part of a
    // room's state by construction, so its absence there is a gap in our own
    // bookkeeping, never a claim by the sender. The map built from an event's
    // NAMED auth_events must not be filled this way for pre-v12 rooms, where
    // the spec requires the sender to name the create event and rejects an
    // event that does not (v12 forbids naming it, and is filled explicitly).
    auto fill_create_from_room_state(events::AuthEventMap& map, database::PersistentStore const& store,
                                     std::string_view room_id) -> void
    {
        if (std::holds_alternative<std::nullptr_t>(map.create.storage()))
        {
            auto const create_state =
                std::ranges::find_if(store.state, [&](database::PersistentStateEvent const& state) {
                    return state.room_id == room_id && state.event_type == "m.room.create" && state.state_key.empty();
                });
            if (create_state != store.state.end())
            {
                map.create = create_event_json_for_room(store, room_id);
                map.create_event_id = create_state->event_id;
            }
        }
    }

    [[nodiscard]] auto validate_auth_events_selection(
        database::PersistentStore const& store, std::string_view room_id, canonicaljson::Value const& pdu,
        rooms::RoomVersionPolicy const& policy, std::string_view event_type, std::string_view sender,
        std::optional<std::string> const& state_key, std::string_view third_party_invite_token,
        std::vector<std::string> const& auth_event_ids) -> AuthEventsSelectionCheck
    {
        auto const permitted =
            events::permitted_auth_event_keys(pdu, policy, event_type, sender, state_key, third_party_invite_token);
        auto seen = std::vector<std::pair<std::string, std::string>>{};
        seen.reserve(auth_event_ids.size());
        for (auto const& id : auth_event_ids)
        {
            auto const it = store.events.find(id);
            if (it == store.events.end())
            {
                return AuthEventsSelectionCheck::unresolvable;
            }
            if (it->status == "rejected")
            {
                // Auth rule 2.3: a receipt-rejected event cannot authorize another PDU.
                // Soft-failed events and outliers are not receipt rejections.
                return AuthEventsSelectionCheck::disallowed;
            }
            if (it->room_id != room_id)
            {
                return AuthEventsSelectionCheck::disallowed; // auth event from another room
            }
            auto const parsed = canonicaljson::parse_lossless(it->json);
            auto const* obj = parsed.error == canonicaljson::ParseError::none
                                  ? std::get_if<canonicaljson::Object>(&parsed.value.storage())
                                  : nullptr;
            auto const* type = obj != nullptr ? string_member(*obj, "type") : nullptr;
            if (type == nullptr)
            {
                return AuthEventsSelectionCheck::disallowed;
            }
            // rooms/v11.md rule 2.2 rejects entries that do not match auth events selection, and
            // selection (server-server-api.md) names "a subset of the room state". An event with no
            // state_key is not room state, whatever its type says, and the state resolution walk
            // cannot follow it, so naming one would stop resolution over every chain reaching it.
            auto const* named_state_key = string_member(*obj, "state_key");
            if (named_state_key == nullptr)
            {
                return AuthEventsSelectionCheck::disallowed;
            }
            auto const key = std::make_pair(*type, *named_state_key);
            if (std::ranges::find(seen, key) != seen.end())
            {
                return AuthEventsSelectionCheck::disallowed; // duplicate (type, state_key)
            }
            seen.push_back(key);
            if (std::ranges::find(permitted, key) == permitted.end())
            {
                return AuthEventsSelectionCheck::disallowed; // not a permitted selection
            }
        }
        return AuthEventsSelectionCheck::ok;
    }

    // What the state before an event (receipt step 5) and the room's current state (step 6) say about it.
    enum class StateVerdict : std::uint8_t
    {
        accepted,
        // Step 5 denied it on a state this server computed. Final.
        rejected,
        // Step 6 denied it. It keeps its part in state resolution.
        soft_failed,
        // Step 5 denied it on a state one peer listed, and nothing this server knows allows it (ADR-0918). Recorded as
        // soft_failed, because that state proves nothing, but with the after-state of a rejected event: the state
        // before it, without it.
        withheld,
    };

    struct StateJudgement final
    {
        StateVerdict verdict{StateVerdict::accepted};
        std::string reason{};
    };

    // Receipt steps 5 and 6 for an event that has passed step 4: the one place that judges an event on a state, for a
    // PDU from /send, a fetched event and a membership from /send_join.
    //
    // A state one peer listed (`state_before.asserted`) may lack what allows the event, or hold an old value of it, so
    // it never rejects (ADR-0918). The event is then judged on the current state with the newer facts of its own auth
    // chain. Where that allows it, and still does with what the listed state may know that is newer, it is accepted and
    // `state_before` becomes that state, so what the peer left out is not carried on. `runtime.mutex` must be held.
    [[nodiscard]] auto judge_on_room_state(database::PersistentStore const& store, std::string_view room_id,
                                           rooms::RoomVersionPolicy const& policy, canonicaljson::Value const& pdu,
                                           federation::InboundPduEnvelope const& envelope,
                                           std::string_view third_party_invite_token, StateBeforeResult& state_before)
        -> StateJudgement
    {
        auto const authorising_user = events::join_authorising_user(pdu);
        auto const decide = [&](std::vector<database::PersistentStateGroupStateEntry> const& entries) {
            auto map = build_auth_event_map_from_entries(store, entries, envelope.sender,
                                                         envelope.state_key.value_or(std::string{}),
                                                         envelope.event_type, third_party_invite_token,
                                                         authorising_user);
            fill_create_from_room_state(map, store, room_id);
            return events::authorize_event_against_auth_events(pdu, policy, map);
        };
        auto const state_here = [&] {
            auto here =
                held_state_with_newer_facts(store, room_id, policy, pdu, envelope.event_id, envelope.auth_event_ids);
            return here.has_value() && decide(here->state).allowed ? std::move(here) : std::nullopt;
        };

        auto const before = decide(state_before.state);
        if (before.allowed)
        {
            auto const current = decide(state_entries_for_room(store, room_id));
            if (current.allowed || (state_before.asserted && state_here().has_value()))
            {
                return {};
            }
            return {StateVerdict::soft_failed,
                    "event auth denied against current state (soft failure): " + current.reason};
        }
        if (!state_before.asserted)
        {
            return {StateVerdict::rejected, "event auth denied against state before the event: " + before.reason};
        }
        if (auto here = state_here();
            here.has_value() &&
            decide(with_listed_auth_events(store, policy, pdu, state_before.state, here->state)).allowed)
        {
            state_before = std::move(*here);
            return {};
        }
        return {StateVerdict::withheld, "event auth denied against a state before it that one server listed: " +
                                            before.reason};
    }

    [[nodiscard]] auto response(std::uint16_t status, std::string body,
                                std::vector<std::pair<std::string, std::string>> headers = {}) -> LocalHttpResponse
    {
        return {status, std::move(body), std::move(headers)};
    }

    [[nodiscard]] auto response_from_operation(OperationResult result, std::uint16_t ok_status = 200U)
        -> LocalHttpResponse
    {
        if (result.ok)
        {
            auto out = response(ok_status, std::move(result.value));
            out.memory = std::move(result.memory);
            return out;
        }
        auto out = response(result.status, result.reason);
        out.errcode = result.errcode;
        return out;
    }

    // A room operation's result, where a failure with no status is a refusal
    // (403). The errcode travels with it so the client API can return, for
    // example, M_TOO_LARGE rather than the generic code for its status.
    [[nodiscard]] auto response_from_room_operation(OperationResult result) -> LocalHttpResponse
    {
        if (!result.ok && result.status == 0U)
        {
            result.status = 403U;
        }
        return response_from_operation(std::move(result));
    }

    [[nodiscard]] auto response_from_media_operation(OperationResult const& result) -> LocalHttpResponse
    {
        auto out = response(result.status, result.ok ? result.value : result.reason);
        out.errcode = result.errcode;
        if (result.ok)
        {
            // ADR-0211: the stored upload filename crosses the internal boundary
            // in a field, never a header; the client API builds
            // Content-Disposition from it.
            out.media_filename = result.media_filename;
            out.body_stream = result.body_stream;
        }
        if (result.retry_after_ms > 0U)
        {
            // A throttled result (the client-outbound budget, ADR-0079) carries its
            // delay across the internal boundary as the standard header, in seconds.
            out.headers.emplace_back("Retry-After", std::to_string((result.retry_after_ms + 999U) / 1000U));
        }
        return out;
    }

    // Extracts `access_token` from a request target's query string
    // (`?access_token=...`), percent-decoded. Used by the federation OpenID
    // userinfo endpoint, which -- unlike every other federation route --
    // carries its credential as a query parameter rather than an X-Matrix
    // Authorization header (Matrix v1.19 SS API §OpenID).
    [[nodiscard]] auto access_token_from_query(std::string_view target) -> std::string
    {
        auto const query_pos = target.find('?');
        if (query_pos == std::string_view::npos)
        {
            return {};
        }
        auto query = target.substr(query_pos + 1U);
        while (!query.empty())
        {
            auto const amp = query.find('&');
            auto const pair = query.substr(0U, amp);
            auto const eq = pair.find('=');
            if (eq != std::string_view::npos && pair.substr(0U, eq) == "access_token")
            {
                return core::percent_decode(pair.substr(eq + 1U));
            }
            if (amp == std::string_view::npos)
            {
                break;
            }
            query = query.substr(amp + 1U);
        }
        return {};
    }

    // Serves GET /_matrix/federation/v1/openid/userinfo (Matrix v1.19 SS API
    // §OpenID). Deliberately bypasses the X-Matrix signed-request machinery
    // entirely -- the spec marks this endpoint "Requires authentication: No"
    // because the caller may be any third-party service, not necessarily a
    // homeserver -- and consults only auth_service's federation_openid_
    // userinfo, which in turn only ever reads the openid_tokens table (never
    // access_tokens/sessions; see docs/threat-model.md). "Unknown" and
    // "expired" tokens are intentionally indistinguishable: both hit the
    // std::nullopt branch and get the spec's one 401 M_UNKNOWN_TOKEN body.
    [[nodiscard]] auto federation_openid_userinfo_response(HomeserverRuntime const& runtime,
                                                           LocalHttpRequest const& request) -> LocalHttpResponse
    {
        auto const token = access_token_from_query(request.target);
        auto const user_id = federation_openid_userinfo(runtime, token);
        if (!user_id.has_value())
        {
            auto error_object = canonicaljson::Object{};
            error_object.push_back(
                canonicaljson::make_member("errcode", canonicaljson::Value{std::string{"M_UNKNOWN_TOKEN"}}));
            error_object.push_back(canonicaljson::make_member(
                "error", canonicaljson::Value{std::string{"Access token unknown or expired"}}));
            auto const serialized = canonicaljson::serialize_canonical(canonicaljson::Value{std::move(error_object)});
            return response(401U, serialized.error == canonicaljson::CanonicalJsonError::none ? serialized.output
                                                                                              : std::string{});
        }
        auto sub_object = canonicaljson::Object{};
        sub_object.push_back(canonicaljson::make_member("sub", canonicaljson::Value{*user_id}));
        auto const serialized = canonicaljson::serialize_canonical(canonicaljson::Value{std::move(sub_object)});
        return response(200U, serialized.error == canonicaljson::CanonicalJsonError::none ? serialized.output
                                                                                          : std::string{});
    }

    // Admin-route auth gate for `/_merovingian/admin/*`. Returns std::nullopt
    // when the caller is a confirmed admin (the route proceeds and builds its
    // own success response); otherwise returns the 401/403 denial response —
    // 401 for a missing/invalid token, 403 for a valid non-admin token, per
    // the v1.19 admin-surface consistency fix (mirrors /_matrix/client/v3/admin/*).
    [[nodiscard]] auto admin_auth_denied(HomeserverRuntime& runtime, std::string_view access_token,
                                         observability::CorrelationContext const& correlation)
        -> std::optional<LocalHttpResponse>
    {
        auto const admin = require_admin(runtime, access_token);
        if (admin.user_id.has_value())
        {
            return std::nullopt;
        }
        auto const missing = admin.denial == AdminAuthResult::Denial::missing_token;
        auto const status = static_cast<std::uint16_t>(missing ? 401 : 403);
        auto const body = missing ? std::string{"admin authentication required"}
                          : admin.denial == AdminAuthResult::Denial::second_factor_required
                              ? std::string{"admin second factor required"}
                              : std::string{"admin privileges required"};
        return response(status, body, observability_headers(correlation, "text/plain; charset=utf-8"));
    }

    // G3 (ADR-0887): the read-only scrape routes (health, metrics, media metrics) also take the configured scrape
    // token, which is no user and holds no other authority. Checked before `require_admin`, so a scrape is not
    // audited as a rejected access token.
    [[nodiscard]] auto scrape_auth_denied(HomeserverRuntime& runtime, std::string_view access_token,
                                          observability::CorrelationContext const& correlation)
        -> std::optional<LocalHttpResponse>
    {
        if (admin_scrape_token_matches(runtime, access_token))
        {
            return std::nullopt;
        }
        return admin_auth_denied(runtime, access_token, correlation);
    }

    [[nodiscard]] auto starts_with(std::string_view value, std::string_view prefix) noexcept -> bool
    {
        return value.size() >= prefix.size() && value.substr(0U, prefix.size()) == prefix;
    }

    [[nodiscard]] auto object_member(canonicaljson::Object const& object, std::string_view key) noexcept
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

    [[nodiscard]] auto string_member(canonicaljson::Object const& object, std::string_view key) noexcept
        -> std::string const*
    {
        auto const* value = object_member(object, key);
        return value == nullptr ? nullptr : std::get_if<std::string>(&value->storage());
    }

    [[nodiscard]] auto content_membership(canonicaljson::Object const& event) noexcept -> std::string const*
    {
        auto const* content_value = object_member(event, "content");
        auto const* content =
            content_value == nullptr ? nullptr : std::get_if<canonicaljson::Object>(&content_value->storage());
        return content == nullptr ? nullptr : string_member(*content, "membership");
    }

    // What this server already did with the event of an inbound invite (ADR-0964).
    enum class RepeatedInvite : std::uint8_t
    {
        new_event,   // the event is not stored
        known_event, // stored, as a room's history brings it, but the invited user was never told
        handled,     // stored, and the user was invited by it or has a later membership
        other_event, // another event has this ID; no caller lets that through, since the ID is the event's hash
    };

    [[nodiscard]] auto classify_repeated_invite(database::PersistentStore const& store,
                                                federation::InviteRequest const& invite, std::string_view sender,
                                                std::string_view target_user,
                                                database::PersistentMembership const* held_membership) -> RepeatedInvite
    {
        auto const stored = store.events.find(invite.event_id);
        if (stored == store.events.end())
        {
            return RepeatedInvite::new_event;
        }
        auto const parsed = canonicaljson::parse_lossless(stored->json);
        auto const* const event = std::get_if<canonicaljson::Object>(&parsed.value.storage());
        auto const* const type = event == nullptr ? nullptr : string_member(*event, "type");
        auto const* const state_key = event == nullptr ? nullptr : string_member(*event, "state_key");
        auto const* const membership = event == nullptr ? nullptr : content_membership(*event);
        if (stored->room_id != invite.room_id || stored->sender_user_id != sender || type == nullptr ||
            *type != "m.room.member" || state_key == nullptr || *state_key != target_user || membership == nullptr ||
            *membership != "invite")
        {
            return RepeatedInvite::other_event;
        }
        if (held_membership != nullptr)
        {
            auto const pending = held_membership->membership == "invite";
            return pending && database::find_invite_row(store, invite.room_id, target_user) == nullptr
                       ? RepeatedInvite::known_event
                       : RepeatedInvite::handled;
        }
        // A user who rejected the invite and forgot the room has no membership row, but the state still names the
        // leave.
        auto const current = database::find_current_state_event_id(store, invite.room_id, "m.room.member", target_user);
        return current.has_value() && *current != invite.event_id ? RepeatedInvite::handled
                                                                  : RepeatedInvite::known_event;
    }

    [[nodiscard]] auto server_name_from_user_id(std::string_view user_id) -> std::string_view
    {
        return auth::user_id_server_name(user_id);
    }

    // Whether other servers may invite the user: a deactivated account can neither accept an invite nor reject one, so
    // an invite to it would only take room (ADR-0965).
    [[nodiscard]] auto local_user_can_be_invited(LocalDatabase const& database, std::string_view user_id) noexcept
        -> bool
    {
        return std::ranges::any_of(database.users, [&](LocalUser const& user) {
            return user.user_id == user_id && !user.deactivated;
        });
    }

    // The room's local members, from the roster's per-server group: the work is the number of local members, not of the
    // roster or of the accounts on the server (C32, ADR-0706). A roster member on this server's name joined through
    // this server, so it needs no second look in the account list.
    [[nodiscard]] auto joined_local_members(LocalDatabase const& database, std::string_view room_id,
                                            std::string_view local_server) -> std::vector<std::string>
    {
        auto const* const room = find_local_room(database, room_id);
        return room == nullptr ? std::vector<std::string>{} : room->members.members_of_server(local_server);
    }

    // True when a joined member of `joiner`'s server is in the room. Read before the joiner's membership is applied
    // to the roster: a server that already has one has been sent the local members' device lists.
    [[nodiscard]] auto joiner_server_already_in_room(HomeserverRuntime const& runtime, std::string_view room_id,
                                                     std::string_view joining_user_id) -> bool
    {
        auto const* const room = find_local_room(runtime.database, room_id);
        return room != nullptr && room->members.has_member_of_server(server_name_from_user_id(joining_user_id));
    }

    // C11 (ADR-0711): main's store is changed by its writers under runtime.mutex, and the federation core calls the
    // read providers below without it, so each reads under it. A federation worker answers from its own snapshot,
    // guarded against the reload swap by StoreReadGuard instead (it sets `federation_policy_decided_upstream`), and
    // takes no lock here. The providers do no network I/O, so the lock is never held across any. Recursive: a caller
    // that already holds it takes it again.
    [[nodiscard]] auto main_store_read_lock(HomeserverRuntime const& runtime) -> RuntimeLock
    {
        return runtime.federation_policy_decided_upstream ? RuntimeLock{} : RuntimeLock{runtime.mutex};
    }

    // Adds one m.device_list_update transaction to `batch` for each of the user's devices that has keys.
    auto add_device_list_updates(HomeserverRuntime& runtime, std::string_view destination, std::string_view user_id,
                                 std::uint64_t stream_id, std::vector<federation::OutboundTransaction>& batch) -> void
    {
        auto const& store = runtime.database.persistent_store;
        // Shared with ClientServerRuntime.cpp's broadcast so both carry the
        // device keys with the owner's cross-signing signatures, built with one lookup (F-05, ADR-0582).
        auto const updates = federation::build_device_list_update_batch(store, user_id, std::nullopt,
                                                                        static_cast<std::int64_t>(stream_id));
        for (auto const& entry : updates.entries)
        {
            if (!entry.has_keys)
            {
                continue;
            }
            auto const tx_body = federation::build_edu_transaction_body(runtime.config.server().server_name,
                                                                        "m.device_list_update", entry.content);
            if (!tx_body.has_value())
            {
                continue;
            }
            auto const tx_id = federation::make_federation_transaction_id();
            auto target = "/_matrix/federation/v1/send/" + tx_id;
            auto transaction = federation::make_outbound_transaction(std::string{destination}, "PUT", target,
                                                                     runtime.config.server().server_name, *tx_body);
            transaction.transaction_id = tx_id;
            batch.push_back(std::move(transaction));
        }
    }

    // Queues `batch` in parts of at most `max_device_list_transactions_per_commit`, one commit for each part, and
    // empties it. Without `all`, only full parts are queued. Returns how many the worker refused.
    [[nodiscard]] auto enqueue_device_list_updates(HomeserverRuntime& runtime,
                                                   std::vector<federation::OutboundTransaction>& batch,
                                                   bool all) -> std::size_t
    {
        // As many as one commit of the client API's broadcasts takes.
        auto constexpr max_device_list_transactions_per_commit = std::size_t{512U};
        auto refused = std::size_t{0U};
        auto taken = std::size_t{0U};
        while (batch.size() - taken >= max_device_list_transactions_per_commit || (all && taken < batch.size()))
        {
            auto const count = std::min(max_device_list_transactions_per_commit, batch.size() - taken);
            auto const first = batch.begin() + static_cast<std::ptrdiff_t>(taken);
            auto part = std::vector<federation::OutboundTransaction>{
                std::make_move_iterator(first), std::make_move_iterator(first + static_cast<std::ptrdiff_t>(count))};
            auto const accepted = runtime.dispatch_worker->enqueue_batch(std::move(part));
            refused += static_cast<std::size_t>(std::ranges::count(accepted, false));
            taken += count;
        }
        batch.erase(batch.begin(), batch.begin() + static_cast<std::ptrdiff_t>(taken));
        return refused;
    }

    // Sends every local member's device lists to the server of a user who just joined, unless that server already had
    // a joined member in the room (`server_already_in_room`, read before the roster changed): then it has them and is
    // told of changes as they happen. The work is one pass over the local members' devices (C32, ADR-0706).
    auto broadcast_local_device_lists_to_remote_joiner(HomeserverRuntime& runtime, std::string_view room_id,
                                                       std::string_view joining_user_id, bool server_already_in_room)
        -> void
    {
        if (runtime.dispatch_worker == nullptr || server_already_in_room)
        {
            return;
        }
        auto const destination = server_name_from_user_id(joining_user_id);
        if (destination.empty() || destination == runtime.config.server().server_name)
        {
            return;
        }
        auto const stream_id = runtime.database.persistent_store.next_sync_stream_id;
        auto batch = std::vector<federation::OutboundTransaction>{};
        auto refused = std::size_t{0U};
        for (auto const& local_member :
             joined_local_members(runtime.database, room_id, runtime.config.server().server_name))
        {
            add_device_list_updates(runtime, destination, local_member, stream_id, batch);
            refused += enqueue_device_list_updates(runtime, batch, false);
        }
        refused += enqueue_device_list_updates(runtime, batch, true);
        if (refused != 0U)
        {
            LOG_WARNING("Device lists for a joiner's server were refused by the dispatch queue; destination=" +
                        std::string{destination} + " refused=" + std::to_string(refused));
        }
        // MSC4354 (ADR-0856): the joiner's server also learns of this server's own unexpired sticky events, at once
        // rather than after a sender's next refresh. Same guard, same lock as the device lists above; only enqueues.
        std::ignore = push_local_sticky_events_to_server(runtime, room_id, destination);
    }

    // The roster follows the membership rows a recomputation corrected (ADR-0615), after the event's own membership,
    // which a correction may overrule.
    auto apply_recomputed_memberships(HomeserverRuntime& runtime, std::string_view room_id,
                                      std::vector<database::MembershipProjection> const& changes) -> void
    {
        for (auto const& change : changes)
        {
            auto const server_already_in_room = joiner_server_already_in_room(runtime, room_id, change.user_id);
            if (!apply_membership_to_roster(runtime, room_id, change.user_id, change.membership))
            {
                LOG_WARNING("Device-list change persistence failed after a membership followed state resolution; "
                            "room_id=" +
                            std::string{room_id} + " user_id=" + change.user_id);
            }
            if (change.membership == "join")
            {
                broadcast_local_device_lists_to_remote_joiner(runtime, room_id, change.user_id, server_already_in_room);
            }
        }
    }

    // Records what is missing of a stored event whose bookkeeping an earlier version left unfinished, such as a ban
    // that would be undone, when its server sends it again (ADR-0953). True when nothing is missing now.
    // `runtime.mutex` must be held.
    [[nodiscard]] auto finish_stored_event(HomeserverRuntime& runtime, std::string const& event_id) -> bool
    {
        auto& store = runtime.database.persistent_store;
        auto const limits = state_resolution_limits(runtime.config.security().federation.state_resolution);
        if (!event_is_unfinished(store, event_id, limits))
        {
            return true;
        }
        auto const room_id = store.events.find(event_id)->room_id;
        auto const* policy = stored_room_version_policy(store, room_id);
        if (policy == nullptr)
        {
            return false;
        }
        auto const finished =
            finish_event(store, event_id, *policy, limits, allocate_stream_ordering(runtime.database));
        if (!finished)
        {
            LOG_WARNING("The missing state of a stored event could not be recorded; event_id=" + event_id +
                        " room_id=" + room_id);
            return false;
        }
        apply_recomputed_memberships(runtime, room_id, finished.membership_changes);
        auto const sync_stream_id = database::allocate_sync_stream_id(store);
        if (runtime.sync_notifier != nullptr)
        {
            runtime.sync_notifier->publish(visible_stream_position(runtime.database), sync_stream_id);
        }
        notify_room_changed(runtime, room_id);
        return true;
    }

    // The room's version, from its m.room.create through the one accessor
    // (stored_room_version). A room with no stored create (unknown here) falls
    // back to "10", the oldest version this server advertises; a create without
    // room_version is room version 1, which has no policy and is refused.
    [[nodiscard]] auto room_version_from_store(database::PersistentStore const& store, std::string_view room_id)
        -> std::string
    {
        return stored_room_version(store, room_id).value_or("10");
    }

    [[nodiscard]] auto membership_for_endpoint(federation::FederationEndpoint endpoint) -> std::string_view
    {
        switch (endpoint)
        {
        case federation::FederationEndpoint::send_join:
            return "join";
        case federation::FederationEndpoint::send_leave:
            return "leave";
        case federation::FederationEndpoint::send_knock:
            return "knock";
        default:
            return {};
        }
    }

    // `content.third_party_invite.signed.token` of an m.room.member event, or
    // empty. The auth rules need the matching m.room.third_party_invite event.
    [[nodiscard]] auto member_event_third_party_token(canonicaljson::Value const& event) -> std::string
    {
        auto const* event_obj = std::get_if<canonicaljson::Object>(&event.storage());
        auto const* content = event_obj == nullptr ? nullptr : object_member_as_object(*event_obj, "content");
        auto const* third_party_invite =
            content == nullptr ? nullptr : object_member_as_object(*content, "third_party_invite");
        auto const* signed_obj =
            third_party_invite == nullptr ? nullptr : object_member_as_object(*third_party_invite, "signed");
        auto const* token = signed_obj == nullptr ? nullptr : string_member(*signed_obj, "token");
        return token == nullptr ? std::string{} : *token;
    }

    // Outcome of authorising an inbound /invite against a room this server holds.
    struct InviteAuthOutcome final
    {
        bool allowed{true};
        std::uint16_t status{200U};
        std::string body{};
    };

    // Audit FED-5. Spec: SS API v1.19 "Inviting to a room" and "Authorisation
    // rules" (m.room.member, membership "invite"): the sender must be joined
    // and hold invite power, and "If the target user is banned, reject". An
    // invite for a room whose current state we hold is authorised against that
    // state; a room we do not hold (an invite to a remote room) cannot be
    // checked here and is left to the caller's stripped-state handling.
    [[nodiscard]] auto authorize_invite_against_local_room(HomeserverRuntime const& runtime, std::string_view room_id,
                                                           std::string_view room_version,
                                                           canonicaljson::Value const& event, std::string_view sender,
                                                           std::string_view target_user) -> InviteAuthOutcome
    {
        auto const& store = runtime.database.persistent_store;
        auto const forbidden = [](std::string_view reason) {
            return InviteAuthOutcome{false, 403U, matrix_error("M_FORBIDDEN", reason)};
        };
        auto const stored_version = room_version_from_store(store, room_id);
        if (!room_version.empty() && room_version != stored_version)
        {
            return InviteAuthOutcome{false, 400U,
                                     matrix_error("M_INVALID_PARAM", "invite room_version does not match the room")};
        }
        auto const* policy = rooms::find_room_version_policy(stored_version);
        if (policy == nullptr)
        {
            return forbidden("invite refused: room version is not supported");
        }
        auto auth_map = build_pdu_auth_event_map(store, room_id, sender, target_user, "m.room.member",
                                                 member_event_third_party_token(event));
        fill_create_from_room_state(auth_map, store, room_id);
        auto const decision = events::authorize_event_against_auth_events(event, *policy, auth_map);
        if (!decision.allowed)
        {
            return forbidden("invite refused by the room's authorization rules: " + decision.reason);
        }
        return {};
    }

    [[nodiscard]] auto sign_invite_event(HomeserverRuntime& runtime, canonicaljson::Value const& event_value,
                                         std::string_view room_version) -> std::optional<std::string>
    {
        // Use the active key record without loading the signing secret. In the main
        // process the secret is held by runtime.crypto_provider. The federation worker
        // never signs (ADR-0078): its invite_handler relays to main, which signs.
        auto key = find_active_server_signing_key(runtime);
        if (!key.has_value() || runtime.crypto_provider == nullptr)
        {
            return std::nullopt;
        }
        auto const* policy = rooms::find_room_version_policy(room_version.empty() ? "12" : room_version);
        if (policy == nullptr)
        {
            return std::nullopt;
        }
        auto key_store = RuntimeSigningKeyStore{runtime.config.server().server_name, *key};
        auto signed_event = events::sign_event_for_server(event_value, *policy, key_store, *runtime.crypto_provider,
                                                          runtime.config.server().server_name);
        return signed_event.error.empty() ? std::optional<std::string>{std::move(signed_event.event_json)}
                                          : std::nullopt;
    }

    [[nodiscard]] auto split_pipe_2(std::string_view body) -> std::optional<std::array<std::string_view, 2U>>
    {
        auto const first = body.find('|');
        if (first == std::string_view::npos || first == 0U || first + 1U >= body.size())
        {
            return std::nullopt;
        }
        return std::array<std::string_view, 2U>{body.substr(0U, first), body.substr(first + 1U)};
    }

    [[nodiscard]] auto split_pipe_3(std::string_view body) -> std::optional<std::array<std::string_view, 3U>>
    {
        auto const first = body.find('|');
        auto const second = first == std::string_view::npos ? std::string_view::npos : body.find('|', first + 1U);
        if (first == std::string_view::npos || first == 0U || second == std::string_view::npos ||
            second == first + 1U || second + 1U >= body.size())
        {
            return std::nullopt;
        }
        return std::array<std::string_view, 3U>{body.substr(0U, first), body.substr(first + 1U, second - first - 1U),
                                                body.substr(second + 1U)};
    }

    [[nodiscard]] auto split_pipe_4(std::string_view body) -> std::optional<std::array<std::string_view, 4U>>
    {
        auto fields = std::array<std::string_view, 4U>{};
        auto remaining = body;
        for (auto index = std::size_t{0U}; index < fields.size(); ++index)
        {
            if (index + 1U == fields.size())
            {
                fields[index] = remaining;
                break;
            }
            auto const separator = remaining.find('|');
            if (separator == std::string_view::npos)
            {
                return std::nullopt;
            }
            fields[index] = remaining.substr(0U, separator);
            remaining = remaining.substr(separator + 1U);
        }
        // The first three fields are the wrapper's own and are always present. The last is the
        // client's body, and a body may be empty: such an upload has to reach the media service so
        // that the media ID's state (409 for a media ID that already has content) and the policy's
        // own refusal of an empty file ("empty media upload") answer, not this framing check.
        if (fields[0].empty() || fields[1].empty() || fields[2].empty())
        {
            return std::nullopt;
        }
        return fields;
    }

    [[nodiscard]] auto split_pipe_6(std::string_view body) -> std::optional<std::array<std::string_view, 6U>>
    {
        auto fields = std::array<std::string_view, 6U>{};
        auto remaining = body;
        for (auto index = std::size_t{0U}; index < fields.size(); ++index)
        {
            auto const separator = remaining.find('|');
            if (index + 1U == fields.size())
            {
                fields[index] = remaining;
                break;
            }
            if (separator == std::string_view::npos)
            {
                return std::nullopt;
            }
            fields[index] = remaining.substr(0U, separator);
            remaining = remaining.substr(separator + 1U);
        }
        for (auto const field : fields)
        {
            if (field.empty())
            {
                return std::nullopt;
            }
        }
        return fields;
    }

    [[nodiscard]] auto parse_u64(std::string_view value) noexcept -> std::optional<std::uint64_t>
    {
        if (value.empty())
        {
            return std::nullopt;
        }
        auto result = std::uint64_t{0U};
        for (auto const character : value)
        {
            if (character < '0' || character > '9')
            {
                return std::nullopt;
            }
            auto const digit = static_cast<std::uint64_t>(character - '0');
            if (result > (std::numeric_limits<std::uint64_t>::max() - digit) / 10U)
            {
                return std::nullopt;
            }
            result = (result * 10U) + digit;
        }
        return result;
    }

    [[nodiscard]] auto parse_bool_flag(std::string_view value) noexcept -> std::optional<bool>
    {
        if (value == "canonical" || value == "true" || value == "clean")
        {
            return true;
        }
        if (value == "uncanonical" || value == "false" || value == "dirty")
        {
            return false;
        }
        return std::nullopt;
    }

    // Pipe-delimited federation auth token used by integration-test fixtures:
    // origin|key_id|signature|destination|now_ts|canonical_json_verified.
    [[nodiscard]] auto parse_signed_federation_request(LocalHttpRequest const& request,
                                                       config::ServerConfig const& server)
        -> std::optional<federation::SignedFederationRequest>
    {
        auto const fields = split_pipe_6(request.access_token);
        if (!fields.has_value())
        {
            return std::nullopt;
        }
        auto const now_ts = parse_u64((*fields)[4]);
        auto const canonical_json_verified = parse_bool_flag((*fields)[5]);
        if (!now_ts.has_value() || !canonical_json_verified.has_value())
        {
            return std::nullopt;
        }
        auto signed_request = federation::SignedFederationRequest{};
        signed_request.method = request.method;
        signed_request.target = request.target;
        signed_request.origin = std::string{(*fields)[0]};
        signed_request.key_id = std::string{(*fields)[1]};
        signed_request.signature = std::string{(*fields)[2]};
        signed_request.destination = std::string{(*fields)[3]};
        signed_request.now_ts = *now_ts;
        signed_request.canonical_json_verified = *canonical_json_verified;
        signed_request.body = request.body;
        // Budgets pre-authentication remote-key resolution (#487); see
        // SignedFederationRequest::remote_addr. Resolved through trusted_proxies
        // and IPv6-prefix grouping for the same reason as the federation_proxy
        // path.
        signed_request.remote_addr = rate_limit_client_key(request, server);
        return signed_request;
    }

    [[nodiscard]] auto path_suffix(std::string_view target, std::string_view prefix) noexcept -> std::string_view
    {
        return starts_with(target, prefix) ? target.substr(prefix.size()) : std::string_view{};
    }

    struct StatePutPathParts final
    {
        std::string room_id{};
        std::string event_type{};
        std::string state_key{};
    };

    // Parses the path suffix after /_matrix/client/v3/rooms/ for a
    // PUT .../state/{eventType}[/{stateKey}] request.  The room_id,
    // event type and optional state key are percent-decoded exactly as
    // the full client-server path parser does in ClientServerRuntime.cpp.
    [[nodiscard]] auto room_state_put_path_parts(std::string_view suffix) -> std::optional<StatePutPathParts>
    {
        auto constexpr marker = std::string_view{"/state/"};
        auto const marker_pos = suffix.find(marker);
        if (marker_pos == std::string_view::npos || marker_pos == 0U)
        {
            return std::nullopt;
        }
        auto const event_and_key = suffix.substr(marker_pos + marker.size());
        if (event_and_key.empty())
        {
            return std::nullopt;
        }
        auto const separator = event_and_key.find('/');
        auto const event_type =
            separator == std::string_view::npos ? event_and_key : event_and_key.substr(0U, separator);
        auto const state_key =
            separator == std::string_view::npos ? std::string_view{} : event_and_key.substr(separator + 1U);
        return StatePutPathParts{
            core::percent_decode_path_component(suffix.substr(0U, marker_pos)),
            core::percent_decode_path_component(event_type),
            core::percent_decode_path_component(state_key),
        };
    }

    // Builds the JSON body expected by send_event for a state event created
    // from a PUT /rooms/{roomId}/state/{eventType}[/{stateKey}] request.
    // The content must be a JSON object; otherwise std::nullopt is returned.
    [[nodiscard]] auto make_state_event_body(std::string_view event_type, std::string_view state_key,
                                             std::string_view content) -> std::optional<std::string>
    {
        auto parsed = canonicaljson::parse_lossless(content);
        if (parsed.error != canonicaljson::ParseError::none ||
            std::get_if<canonicaljson::Object>(&parsed.value.storage()) == nullptr)
        {
            return std::nullopt;
        }
        // State events on this route always carry a state_key, even when it is
        // the empty string.  Omitting the key would make the event a message
        // event and prevent it from replacing current room state.
        auto members = canonicaljson::Object{
            canonicaljson::make_member("type", canonicaljson::Value{std::string{event_type}}),
            canonicaljson::make_member("content", std::move(parsed.value)),
            canonicaljson::make_member("state_key", canonicaljson::Value{std::string{state_key}}),
        };
        return canonicaljson::serialize_canonical(canonicaljson::Value{canonicaljson::Object{std::move(members)}})
            .output;
    }

    // Tiny, allocation-light query string parser used by the audit-filter
    // handler. Splits on '&', then on '=' once per segment. Empty keys
    // are dropped, empty values are kept. The returned views are
    // substrings of the input — the caller must own the input buffer
    // for the lifetime of the views.
    [[nodiscard]] auto parse_audit_query_string(std::string_view query)
        -> std::vector<std::pair<std::string_view, std::string_view>>
    {
        auto out = std::vector<std::pair<std::string_view, std::string_view>>{};
        auto remaining = query;
        while (!remaining.empty())
        {
            auto const amp = remaining.find('&');
            auto const segment = remaining.substr(0U, amp);
            if (!segment.empty())
            {
                auto const eq = segment.find('=');
                if (eq == std::string_view::npos)
                {
                    out.emplace_back(segment, std::string_view{});
                }
                else
                {
                    out.emplace_back(segment.substr(0U, eq), segment.substr(eq + 1U));
                }
            }
            if (amp == std::string_view::npos)
            {
                break;
            }
            remaining = remaining.substr(amp + 1U);
        }
        return out;
    }

    // Parses a timeout_ms query value: digits only, saturating at a day.
    [[nodiscard]] auto parse_timeout_ms(std::string_view value) noexcept -> std::optional<std::uint32_t>
    {
        if (value.empty() || value.size() > 12U)
        {
            return std::nullopt;
        }
        auto result = std::uint64_t{0U};
        for (auto const ch : value)
        {
            if (ch < '0' || ch > '9')
            {
                return std::nullopt;
            }
            result = result * 10U + static_cast<std::uint64_t>(ch - '0');
        }
        return static_cast<std::uint32_t>(std::min<std::uint64_t>(result, 86400000U));
    }

    struct ThumbnailParams final
    {
        std::uint32_t width{0U};
        std::uint32_t height{0U};
        media::ThumbnailMethod method{media::ThumbnailMethod::scale};
    };

    // Parses the Matrix thumbnail query parameters (`width`, `height`, `method`)
    // from a request target. Defaults follow the CS API: method `scale`, and a
    // zero dimension means the request is unusable (the handler then falls back
    // to serving the original media).
    [[nodiscard]] auto parse_thumbnail_params(std::string_view target) -> ThumbnailParams
    {
        auto params = ThumbnailParams{};
        auto const query_start = target.find('?');
        if (query_start == std::string_view::npos)
        {
            return params;
        }
        auto const parse_dimension = [](std::string_view value) -> std::uint32_t {
            auto result = std::uint32_t{0U};
            for (auto const ch : value)
            {
                if (ch < '0' || ch > '9' || result > 429496U)
                {
                    return 0U;
                }
                result = result * 10U + static_cast<std::uint32_t>(ch - '0');
            }
            return result;
        };
        for (auto const& kv : parse_audit_query_string(target.substr(query_start + 1U)))
        {
            if (kv.first == "width")
            {
                params.width = parse_dimension(kv.second);
            }
            else if (kv.first == "height")
            {
                params.height = parse_dimension(kv.second);
            }
            else if (kv.first == "method" && kv.second == "crop")
            {
                params.method = media::ThumbnailMethod::crop;
            }
        }
        return params;
    }

    // What a remote media download or thumbnail needs to know about its request
    // beyond the media it names: which client to count it against
    // (rate_limit_client_key, so trusted_proxies applies) and whether the caller
    // set allow_remote=false. Only a literal `false` opts out, matching the
    // spec's boolean; anything else leaves the default (true).
    [[nodiscard]] auto remote_media_context(LocalHttpRequest const& request, HomeserverRuntime const& runtime)
        -> RemoteMediaRequestContext
    {
        auto context = RemoteMediaRequestContext{};
        context.client_key = rate_limit_client_key(request, runtime.config.server());
        auto const query_start = request.target.find('?');
        if (query_start != std::string::npos)
        {
            for (auto const& kv : parse_audit_query_string(std::string_view{request.target}.substr(query_start + 1U)))
            {
                if (kv.first == "allow_remote" && kv.second == "false")
                {
                    context.allow_remote = false;
                }
                // ADR-0212: how long to wait for content that has not been
                // uploaded yet. A value that is not a non-negative integer is
                // ignored (the spec default applies); the media service caps it.
                if (kv.first == "timeout_ms")
                {
                    if (auto const parsed = parse_timeout_ms(kv.second); parsed.has_value())
                    {
                        context.timeout_ms = *parsed;
                    }
                }
            }
        }
        return context;
    }

    // MED-4: a thumbnail request also names its requester, for the per-user
    // decode cap. ADR-0212: so does a download, which may wait for an upload.
    [[nodiscard]] auto thumbnail_request_context(LocalHttpRequest const& request, HomeserverRuntime& runtime)
        -> RemoteMediaRequestContext
    {
        auto context = remote_media_context(request, runtime);
        if (!request.access_token.empty())
        {
            context.requester = authenticated_user(runtime, request.access_token).value_or(std::string{});
        }
        return context;
    }

    [[nodiscard]] auto object_member_as_object(canonicaljson::Object const& object, std::string_view key)
        -> canonicaljson::Object const*
    {
        auto const* value = object_member(object, key);
        return value == nullptr ? nullptr : std::get_if<canonicaljson::Object>(&value->storage());
    }

    [[nodiscard]] auto object_member_as_string(canonicaljson::Object const& object, std::string_view key)
        -> std::string const*
    {
        auto const* value = object_member(object, key);
        return value == nullptr ? nullptr : std::get_if<std::string>(&value->storage());
    }

    [[nodiscard]] auto object_member_as_array(canonicaljson::Object const& object, std::string_view key)
        -> canonicaljson::Array const*
    {
        auto const* value = object_member(object, key);
        return value == nullptr ? nullptr : std::get_if<canonicaljson::Array>(&value->storage());
    }

    [[nodiscard]] auto object_member_as_int(canonicaljson::Object const& object, std::string_view key)
        -> std::int64_t const*
    {
        auto const* value = object_member(object, key);
        return value == nullptr ? nullptr : std::get_if<std::int64_t>(&value->storage());
    }

    [[nodiscard]] auto object_member_as_bool(canonicaljson::Object const& object, std::string_view key) -> bool const*
    {
        auto const* value = object_member(object, key);
        return value == nullptr ? nullptr : std::get_if<bool>(&value->storage());
    }

    [[nodiscard]] auto user_belongs_to_origin(std::string_view user_id, std::string_view origin) -> bool
    {
        return !user_id.empty() && server_name_from_user_id(user_id) == origin;
    }

    // True if this server holds any membership row for the room.
    //
    // 0.12.5 audit, findings 12 and 13: ephemeral federation state (typing,
    // receipts) is only meaningful for a room we are actually in, and gating on
    // it is what bounds those vectors. Without it a peer could mint entries for
    // arbitrary invented room_ids and grow them without limit.
    //
    // Any membership, not only "join": a room we have been invited to or have
    // left still has rows a client may sync, and the gate exists to reject rooms
    // this server has never heard of, not to re-derive visibility rules.
    [[nodiscard]] auto room_has_local_membership(HomeserverRuntime const& runtime, std::string_view room_id) -> bool
    {
        return database::has_room_membership_row(runtime.database.persistent_store, room_id);
    }

    // FED-8: a receipt's subject user must be joined to the room. Receipts for
    // invited, knocked, left or banned users are dropped per-room, not per-EDU,
    // because a transaction legitimately batches rooms with different member
    // states. Spec: Matrix Server-Server API v1.19 §m.receipt — receipt updates
    // are only meaningful for users who can actually see the room's events.
    [[nodiscard]] auto user_is_joined_in_room(HomeserverRuntime const& runtime, std::string_view room_id,
                                              std::string_view user_id) -> bool
    {
        auto const* const membership =
            database::find_membership_row(runtime.database.persistent_store, room_id, user_id);
        return membership != nullptr && membership->membership == "join";
    }

    // FED-11: a remote-only, departed or banned membership row does not make
    // this server interested in further unsolicited PDUs. Room metadata and
    // the room-version resolver are not admission signals either.
    [[nodiscard]] auto room_has_current_local_interest(HomeserverRuntime const& runtime, std::string_view room_id)
        -> bool
    {
        return std::ranges::any_of(runtime.database.persistent_store.memberships, [&](auto const& membership) {
            return membership.room_id == room_id && membership.user_id.starts_with('@') &&
                   membership.user_id.find(':') > 1U && membership.user_id.find(':') != std::string::npos &&
                   std::string_view{membership.user_id}.substr(membership.user_id.find(':') + 1U) ==
                       runtime.config.server().server_name &&

                   (membership.membership == "join" || membership.membership == "invite" ||
                    membership.membership == "knock");
        });
    }

    // True when `envelope` is an m.room.member event about a user of this server who has a membership row
    // for the room, in any state. A ban leaves the user with no membership that makes this server interested
    // in the room (room_has_current_local_interest), but the unban that follows is a PDU about that user,
    // and Server-Server API "Transactions" sends it to the target's server for that reason. Without it the
    // ban stayed on record for ever and a later invite, which an unban makes valid, was refused. It still
    // passes the receipt checks like any other PDU; this only admits it to them.
    [[nodiscard]] auto concerns_local_member_with_row(HomeserverRuntime const& runtime,
                                                      federation::InboundPduEnvelope const& envelope) -> bool
    {
        auto const target = envelope.state_key.value_or(std::string{});
        if (envelope.event_type != "m.room.member" || target.empty() ||
            server_name_from_user_id(target) != runtime.config.server().server_name)
        {
            return false;
        }
        return std::ranges::any_of(runtime.database.persistent_store.memberships,
                                   [&](database::PersistentMembership const& membership) {
                                       return membership.room_id == envelope.room_id && membership.user_id == target;
                                   });
    }

    // ADR-0747: whether the sender of `envelope`, a user of another server, holds a membership in `room_id` that a
    // leave of their own ends: `join`, `invite` or `knock`. One leave turns the row into `leave`, so each such row
    // admits one stored leave, never one per request. The leave that did so is admitted again while it is still the
    // sender's current membership, so a retry after a lost answer reaches the resend branch, which answers it without
    // storing anything (ADR-0591 point 3); any other leave is refused here.
    [[nodiscard]] auto remote_member_may_leave(HomeserverRuntime const& runtime, std::string_view room_id,
                                               federation::InboundPduEnvelope const& envelope) -> bool
    {
        auto const& user_id = envelope.sender;
        if (user_id.empty() || server_name_from_user_id(user_id) == runtime.config.server().server_name)
        {
            return false;
        }
        auto const& store = runtime.database.persistent_store;
        auto const* const membership = database::find_membership_row(store, room_id, user_id);
        if (membership != nullptr && (membership->membership == "join" || membership->membership == "invite" ||
                                      membership->membership == "knock"))
        {
            return true;
        }
        auto const current_membership_id =
            database::find_current_state_event_id(store, room_id, "m.room.member", user_id);
        return current_membership_id.has_value() && *current_membership_id == envelope.event_id;
    }

    // F-12 (ADR-0591): the admission gate of send_join, send_leave and send_knock, before anything is stored or any
    // state is read for an answer. A room this server has no current local interest in is not one it can act as the
    // resident of, so a request for it is refused with nothing written, as the /send path refuses an unsolicited
    // room. Spec "Knocking upon a room" lists 404 for "the room ... is unknown to the receiving server"; send_join and
    // send_leave list no code for this case, so those are 403 M_FORBIDDEN. The membership acceptor is the one place
    // this runs, and it is the callback both the direct path and main's side of the worker relay call.
    // The one exception (ADR-0747, superseding part of ADR-0591 point 1): a send_leave whose sender this server holds
    // as joined, invited or knocking. This server is still the resident other servers name for that user (it sent
    // the invite, or the room ID names it), the spec lists no refusal for a room its last member left ("Leaving Rooms
    // (Rejecting Invites)"), and refusing left the user unable to leave at all. The row bounds what is stored, the
    // agreement and outcome gates still run, and send_leave carries no state, so F-10 and F-12 stay closed.
    [[nodiscard]] auto membership_admission_refusal(HomeserverRuntime const& runtime,
                                                    federation::FederationEndpoint endpoint, std::string_view room_id,
                                                    federation::InboundPduEnvelope const& envelope)
        -> std::optional<federation::MembershipAcceptResult>
    {
        if (room_has_current_local_interest(runtime, room_id))
        {
            return std::nullopt;
        }
        if (endpoint == federation::FederationEndpoint::send_leave &&
            remote_member_may_leave(runtime, room_id, envelope))
        {
            return std::nullopt;
        }
        if (endpoint == federation::FederationEndpoint::send_knock)
        {
            return federation::MembershipAcceptResult{
                false, 404U, std::string{"this server has no local member in that room"}, {}, {}};
        }
        return federation::MembershipAcceptResult{
            false, 403U, std::string{"this server has no local member in that room"}, {}, {}};
    }

    // FED-6, F-10: the event must be the membership the endpoint names, in the room and with the event ID the request
    // names, about its own sender, and from a user of the origin. It runs after admission and BEFORE an already stored
    // event is answered again: a worker relay is untrusted (ADR-0071) and is checked here, not by the request layer,
    // so a stored leave relayed as send_knock would otherwise be answered with the room's stripped state. Origin
    // authentication and event-ID computation belong to the callers; the relay has no URL event ID, so it passes empty.
    [[nodiscard]] auto membership_agreement_refusal(federation::FederationEndpoint endpoint, std::string_view room_id,
                                                    std::string_view event_id,
                                                    federation::InboundPduEnvelope const& envelope)
        -> std::optional<federation::MembershipAcceptResult>
    {
        auto const parsed = canonicaljson::parse_lossless(envelope.json);
        if (parsed.error != canonicaljson::ParseError::none)
        {
            return federation::MembershipAcceptResult{false, 400U, std::string{"invalid PDU JSON"}, {}, {}};
        }
        auto const expected_membership = membership_for_endpoint(endpoint);
        if (expected_membership.empty() || envelope.event_type != "m.room.member" || envelope.room_id != room_id ||
            (!event_id.empty() && envelope.event_id != event_id) || !envelope.state_key.has_value() ||
            *envelope.state_key != envelope.sender ||
            events::extract_content_membership(parsed.value) != expected_membership ||
            (!envelope.origin.empty() && server_name_from_user_id(envelope.sender) != envelope.origin))
        {
            return federation::MembershipAcceptResult{
                false,
                400U,
                matrix_error("M_INVALID_PARAM", "membership event does not match endpoint, path or origin"),
                {},
                {}};
        }
        return std::nullopt;
    }

    // F-10, F-12 (ADR-0591): the outcome gate. A membership event that auth rejects or soft-fails is refused and never
    // stored, so the answer (state, auth chain, knock_room_state) is never built for it.
    [[nodiscard]] auto membership_outcome_refusal(std::string_view reason) -> federation::MembershipAcceptResult
    {
        return {false, 403U, std::string{"event auth denied: "} + std::string{reason}, {}, {}};
    }

    // Outcome of a direct_to_device enqueue attempt. `targeted` counts every
    // per-device entry that was well-formed enough to attempt a store;
    // `stored` counts how many of those actually persisted. The two can
    // diverge on a store-layer rejection (e.g. an empty sender/device id) or
    // a backend write failure — callers must not treat targeted > 0 as proof
    // that the key share reached the recipient's queue (#464).
    //
    // The remaining fields say why an EDU (or part of it) was dropped without
    // an attempt (audit FED-3): they are policy drops, not store failures.
    struct DirectToDeviceEnqueueResult final
    {
        std::size_t targeted{0U};
        std::size_t stored{0U};
        // The EDU `sender` is not a user of the sending origin: whole EDU dropped.
        bool sender_not_on_origin{false};
        // message_id absent, not a string, empty or over 32 codepoints: whole EDU dropped.
        bool invalid_message_id{false};
        // The per-message "type" field is empty: the EDU cannot be stored with a
        // valid message_type, so it must not be reported as accepted.
        bool invalid_message_type{false};
        // (origin, sender, message_id) was already recorded in the replay window: whole EDU dropped.
        bool replay{false};
        // Messages dropped because their content is over the to-device message limit (F-14).
        std::size_t dropped_oversized{0U};
        // Target entries skipped because the user is not a local, active account.
        std::size_t skipped_non_local{0U};
        // True when the per-EDU delivery cap was reached and the rest dropped.
        bool truncated{false};
        // The content was not read: other documents hold the memory (ADR-0910). Nothing was stored.
        bool memory_unavailable{false};
        // The origin has used up its deliveries for this time (ADR-0961). Nothing was stored or remembered.
        bool rate_limited{false};
    };

    [[nodiscard]] auto is_active_local_user(HomeserverRuntime const& runtime, std::string_view user_id) -> bool
    {
        if (server_name_from_user_id(user_id) != runtime.config.server().server_name)
        {
            return false;
        }
        auto const* const user = database::find_user_row(runtime.database.persistent_store, user_id);
        return user != nullptr && !user->deactivated;
    }

    // The registered devices of `user_id` that a to-device `device_key`
    // addresses: every one of them for "*" (S-S API "Send-to-device
    // messaging": "all known devices for the user"), the named device when it
    // belongs to the user, and none otherwise.
    [[nodiscard]] auto addressed_devices_for_user(HomeserverRuntime const& runtime, std::string_view user_id,
                                                  std::string_view device_key) -> std::vector<std::string>
    {
        auto devices = std::vector<std::string>{};
        database::for_each_user_device(runtime.database.persistent_store, user_id,
                                       [&](database::PersistentDevice const& device) {
                                           if (device_key == "*" || device.device_id == device_key)
                                           {
                                               devices.push_back(device.device_id);
                                           }
                                           return true;
                                       });
        return devices;
    }

    // Active local users who are joined to at least one room that `subject` is
    // also joined to, according to the current membership rows, sorted and
    // unique. Empty when the subject shares no room with any local user.
    [[nodiscard]] auto local_users_sharing_a_joined_room_with(HomeserverRuntime const& runtime,
                                                              std::string_view subject) -> std::vector<std::string>
    {
        auto const& store = runtime.database.persistent_store;
        auto const subject_rooms = [&] {
            auto rooms = std::unordered_set<std::string_view>{};
            for (auto const& membership : store.memberships)
            {
                if (membership.user_id == subject && membership.membership == "join")
                {
                    rooms.insert(membership.room_id);
                }
            }
            return rooms;
        }();
        auto observers = std::vector<std::string>{};
        if (subject_rooms.empty())
        {
            return observers;
        }
        for (auto const& membership : store.memberships)
        {
            if (membership.membership == "join" && membership.user_id != subject &&
                subject_rooms.contains(membership.room_id) &&
                server_name_from_user_id(membership.user_id) == runtime.config.server().server_name)
            {
                observers.push_back(membership.user_id);
            }
        }
        // De-duplicate first: the account check below scans the user table.
        std::ranges::sort(observers);
        auto const duplicates = std::ranges::unique(observers);
        observers.erase(duplicates.begin(), duplicates.end());
        std::erase_if(observers, [&runtime](std::string const& user_id) {
            return !is_active_local_user(runtime, user_id);
        });
        return observers;
    }

    // Queues the messages of an inbound m.direct_to_device EDU for local
    // devices.
    //
    // Spec: SS API v1.19, "Send-to-device messaging". The sending server
    // asserts `sender`, so it must be a user of that server; `message_id` is
    // "used for idempotence"; the target user IDs are named by the sender and
    // only ours may be delivered to (audit FED-3).
    //
    // The EDU is stored all-or-nothing: every message is built first, then
    // committed in one backend transaction (database::enqueue_to_device_messages),
    // and its (origin, sender, message_id) is recorded in the replay window only
    // after that commit. A failed commit therefore stores nothing and leaves the
    // ID unrecorded, so the origin's resend is delivered in full rather than
    // dropped as a replay (ADR-0166). The whole check, store and record sequence
    // runs under runtime.mutex.
    //
    // The replay window lives in memory only (federation::EduIdempotenceWindow):
    // a restart forgets it, so a replay straddling a restart is delivered again.
    // Persisting it would need a migration and is not required for a
    // best-effort EDU.
    auto enqueue_direct_to_device_messages(HomeserverRuntime& runtime, std::string_view origin,
                                           std::string_view content_json) -> DirectToDeviceEnqueueResult
    {
        auto result = DirectToDeviceEnqueueResult{};
        auto const parsed = canonicaljson::parse_lossless(content_json);
        if (parsed.error != canonicaljson::ParseError::none)
        {
            result.memory_unavailable = parsed.error == canonicaljson::ParseError::memory_unavailable;
            return result;
        }
        auto const* root = std::get_if<canonicaljson::Object>(&parsed.value.storage());
        if (root == nullptr)
        {
            return result;
        }
        auto const* sender = object_member_as_string(*root, "sender");
        auto const* message_type = object_member_as_string(*root, "type");
        auto const* messages = object_member_as_object(*root, "messages");
        if (sender == nullptr || message_type == nullptr || messages == nullptr)
        {
            return result;
        }
        // The federated grammar refuses NUL and more than 255 bytes. The parser has refused text that is not UTF-8.
        if (!user_belongs_to_origin(*sender, origin) || !auth::user_id_is_valid_federated(*sender))
        {
            result.sender_not_on_origin = true;
            return result;
        }
        // The parser accepts \u0000, which no database text can hold: it would refuse the whole batch.
        if (message_type->empty() || message_type->size() > events::max_event_type_length_bytes ||
            message_type->find('\0') != std::string::npos)
        {
            result.invalid_message_type = true;
            return result;
        }
        auto const* message_id = object_member_as_string(*root, "message_id");
        if (message_id == nullptr || !federation::direct_to_device_message_id_is_valid(*message_id))
        {
            result.invalid_message_id = true;
            return result;
        }
        // The check, the store and the record are one step against the replay
        // window: another thread's copy of the same EDU must not slip between
        // them. The mutex is recursive, so this is harmless when the caller
        // already holds it.
        auto const guard = RuntimeLock{runtime.mutex};
        auto const now = federation::EduIdempotenceWindow::Clock::now();
        if (runtime.inbound_to_device_window.seen(origin, *sender, *message_id, now))
        {
            result.replay = true;
            return result;
        }
        // The EDU limits of the origin count messages, and one to "*" is up to 1000 deliveries. After the replay check,
        // so a transaction that is tried again passes the EDUs taken in already, and before any device is looked up.
        auto const asked_at = ToDeviceDeliveryBudget::Clock::now();
        if (runtime.to_device_deliveries.wait_for(origin, asked_at) != std::chrono::milliseconds::zero())
        {
            result.rate_limited = true;
            return result;
        }

        // Build every message first. Nothing is stored (and so nothing can be
        // left half stored) until the whole EDU has been validated and capped.
        auto pending = std::vector<database::PersistentToDeviceMessage>{};
        auto users_looked_at = std::size_t{0U};
        auto device_keys_looked_at = std::size_t{0U};
        for (auto const& user_entry : *messages)
        {
            // A peer chooses how many users and devices the EDU names; only so many are looked up (ADR-0603).
            if (users_looked_at == max_inbound_direct_to_device_users ||
                device_keys_looked_at >= max_inbound_direct_to_device_device_keys)
            {
                result.truncated = true;
                break;
            }
            ++users_looked_at;
            auto const* device_map = std::get_if<canonicaljson::Object>(&user_entry.value->storage());
            if (device_map == nullptr)
            {
                continue;
            }
            if (!is_active_local_user(runtime, user_entry.key))
            {
                ++result.skipped_non_local;
                continue;
            }
            for (auto const& device_entry : *device_map)
            {
                if (device_entry.value == nullptr)
                {
                    continue;
                }
                if (device_keys_looked_at == max_inbound_direct_to_device_device_keys)
                {
                    result.truncated = true;
                    break;
                }
                ++device_keys_looked_at;
                auto const devices = addressed_devices_for_user(runtime, user_entry.key, device_entry.key);
                if (devices.empty())
                {
                    continue;
                }
                auto const serialized = canonicaljson::serialize_canonical(*device_entry.value);
                if (serialized.error != canonicaljson::CanonicalJsonError::none)
                {
                    continue;
                }
                // F-14, ADR-0335: a message over the size limit is dropped alone; the sender cannot be told
                // which one, and the rest of the EDU is still delivered.
                if (!database::to_device_content_fits(runtime.database.persistent_store, serialized.output))
                {
                    ++result.dropped_oversized;
                    continue;
                }
                // Each device a wildcard expands to is one delivery against
                // the per-EDU cap, so "*" cannot multiply past it.
                for (auto const& device_id : devices)
                {
                    if (result.targeted >= max_inbound_direct_to_device_deliveries)
                    {
                        result.truncated = true;
                        break;
                    }
                    ++result.targeted;
                    auto message = database::PersistentToDeviceMessage{};
                    message.sender_user_id = *sender;
                    message.target_user_id = user_entry.key;
                    message.target_device_id = device_id;
                    message.message_type = *message_type;
                    message.content_json = serialized.output;
                    pending.push_back(std::move(message));
                }
                if (result.truncated)
                {
                    break;
                }
            }
            if (result.truncated)
            {
                break;
            }
        }

        // One backend transaction for the whole EDU: all of it is stored or none
        // of it is. The ID is remembered only after the commit, so when the commit
        // fails the origin's resend is processed in full instead of being dropped
        // as a replay (an EDU with nothing targeted has nothing to fail).
        if (database::enqueue_to_device_messages(runtime.database.persistent_store, std::move(pending)))
        {
            result.stored = result.targeted;
            // Only what was stored: the origin sends again what was not, and must not wait for that (ADR-0961).
            runtime.to_device_deliveries.charge(origin, result.targeted, asked_at);
            runtime.inbound_to_device_window.record(origin, *sender, *message_id, now);
        }
        return result;
    }

    [[nodiscard]] auto local_media_download_parts(std::string_view suffix)
        -> std::optional<std::array<std::string_view, 2U>>
    {
        // Matrix media download and thumbnail URLs may carry query parameters
        // such as ?allow_redirect=true or ?width=...&height=... ; the slash
        // separator between server_name and media_id must be looked up in the
        // path only, before any '?'.
        auto const query_pos = suffix.find('?');
        auto const path = query_pos == std::string_view::npos ? suffix : suffix.substr(0U, query_pos);
        auto const separator = path.find('/');
        if (separator == std::string_view::npos || separator == 0U || separator + 1U >= path.size())
        {
            return std::nullopt;
        }
        auto const server_name = path.substr(0U, separator);
        auto const media_id = path.substr(separator + 1U);
        // #444: what the repository boundary refuses (media::media_id_is_safe) is refused here, so no such ID is ever
        // sent to another server or parsed further. That includes one over 255 bytes (ADR-0940).
        if (!media::media_id_is_safe(media_id))
        {
            return std::nullopt;
        }
        return std::array<std::string_view, 2U>{server_name, media_id};
    }

    // R17: a download route is {serverName}/{mediaId} or
    // {serverName}/{mediaId}/{fileName}. The file name changes only the
    // Content-Disposition the client API writes, so it is accepted here as one
    // more non-empty segment and otherwise ignored. Thumbnails take no name.
    [[nodiscard]] auto local_media_download_parts_with_name(std::string_view suffix)
        -> std::optional<std::array<std::string_view, 2U>>
    {
        auto const path = suffix.substr(0U, suffix.find('?'));
        auto const first = path.find('/');
        auto const second = first == std::string_view::npos ? first : path.find('/', first + 1U);
        if (second == std::string_view::npos)
        {
            return local_media_download_parts(suffix);
        }
        auto const file_name = path.substr(second + 1U);
        if (file_name.empty() || file_name.find('/') != std::string_view::npos)
        {
            return std::nullopt;
        }
        return local_media_download_parts(path.substr(0U, second));
    }

    // R17: the `filename` query parameter of an upload, percent-decoded.
    [[nodiscard]] auto upload_filename_from_target(std::string_view target) -> std::string
    {
        auto const query_start = target.find('?');
        if (query_start == std::string_view::npos)
        {
            return {};
        }
        for (auto const& kv : parse_audit_query_string(target.substr(query_start + 1U)))
        {
            if (kv.first == "filename")
            {
                return core::percent_decode(kv.second);
            }
        }
        return {};
    }

    // Admin media routes (quarantine/release/remove) take a single path
    // segment with no server_name prefix, unlike the download/thumbnail
    // routes above. Strips any query string, then rejects anything that
    // isn't a safe single path segment: non-empty, no '/', no "..", no
    // embedded space (media::media_id_has_safe_characters). No length limit: an
    // administrator must be able to act on any stored item (ADR-0940).
    // Without this, a request like
    // ".../admin/media/remove/m1_digest?reason=x" would treat the query
    // string as part of the media ID and silently act on the wrong object
    // (or no object at all) instead of rejecting the request outright.
    [[nodiscard]] auto admin_media_id_from_suffix(std::string_view suffix) noexcept -> std::optional<std::string_view>
    {
        auto const query_pos = suffix.find('?');
        auto const media_id = query_pos == std::string_view::npos ? suffix : suffix.substr(0U, query_pos);
        if (!media::media_id_has_safe_characters(media_id))
        {
            return std::nullopt;
        }
        return media_id;
    }

    // Wires all FederationRuntimeState callbacks to production implementations.
    // Called lazily on the first federation request so the runtime is already
    // at a stable address when the lambdas capture references to its fields.
    // Idempotent: the pdu_sink check guards against double-wiring.
    auto wire_federation_callbacks_impl(HomeserverRuntime& runtime) -> void
    {
        if (!runtime.federation.config.enabled || runtime.federation.pdu_sink)
        {
            return;
        }
        // Capture the runtime by pointer for all lambdas — safe because the
        // callbacks are stored inside the same runtime object, which outlives
        // every call made through handle_federation_http_request.
        auto* rt = &runtime;
        auto* outbound = runtime.outbound_client.get();
        auto* discovery = runtime.discovery_network.get();
        auto* cached = runtime.cached_discovery.get();
        auto const timeout = runtime.federation.config.remote_timeout_seconds;

        runtime.federation.pdu_sink =
            [rt](federation::InboundPduEnvelope const& envelope) -> federation::PduIngestionResult {
            // ingest_pdu_event reserves the global stream-ordering/sync ids,
            // serializes on the room stripe, and releases only the global mutex
            // for the backend commit so independent rooms can persist in parallel.
            auto result = ingest_pdu_event(*rt, envelope);
            if (result.status == federation::PduIngestionStatus::accepted)
            {
                if (rt->sync_notifier != nullptr)
                {
                    // ADR-0247: wake syncs only up to the visible position. An earlier
                    // ordering may still be pending, and a waiter woken past it would
                    // find nothing it may be given yet and wake again at once. Read under
                    // runtime.mutex, which ingest_pdu_event no longer holds here; no room
                    // stripe is held either, so this keeps the stripe-then-global order.
                    // ADR-0437: an accepted PDU concerns the room's joined and invited members and, for a
                    // membership event, the user it is about. The set is read in the same hold as the position.
                    auto audience = std::vector<std::string>{};
                    auto const visible = [&] {
                        auto const lock = RuntimeLock{rt->mutex};
                        audience = sync_audience_of_room(
                            rt->database.persistent_store, envelope.room_id,
                            {envelope.event_type == "m.room.member" && envelope.state_key.has_value()
                                 ? std::string_view{*envelope.state_key}
                                 : std::string_view{}});
                        return visible_stream_position(rt->database);
                    }();
                    rt->sync_notifier->publish(visible, result.accepted_sync_stream_id, audience);
                }
                // #479 P1 fix: this is the single convergence point for every
                // accepted federation PDU — both the direct main-process path
                // (InboundRequest.cpp calling runtime.pdu_sink) and the
                // worker-relayed path (WorkerPool.cpp's pdu_ingest handler
                // calling this same runtime_.federation.pdu_sink) land here
                // exactly once per accepted PDU, so this cannot double-deliver.
                // Without this call, an event from a remote room member never
                // reached the push pipeline at all: send_event() (the only
                // other caller of build_pending_push_deliveries) only runs for
                // locally composed events, so a message from a federated room
                // member produced no /notifications row and no Push Gateway
                // request for a local recipient — the normal federated-room
                // case. See RoomService.hpp's deliver_federation_push_
                // notifications doc comment.
                // CSAZ-11: a redaction that has not been applied is not sent to clients
                // (rooms/v3.md "Handling redactions"), so it raises no notification either.
                auto const redaction_withheld = [&]() {
                    auto const guard = RuntimeLock{rt->mutex};
                    return database::redaction_is_withheld(rt->database.persistent_store, envelope.event_id);
                }();
                if (!redaction_withheld)
                {
                    deliver_federation_push_notifications(*rt, envelope, result.accepted_stream_ordering);
                }
            }
            return result;
        };

        runtime.federation.edu_sink =
            [rt](federation::InboundEduEnvelope const& envelope) -> federation::EduDispositionResult {
            switch (envelope.type)
            {
            case federation::EduType::typing: {
                // content: {room_id, user_id, typing}. Parsed with the
                // canonical JSON parser (#425) rather than substring
                // scanning: a user_id containing an escaped quote (e.g.
                // "@a:b\"c") made find('"', ...) stop at the escaped quote,
                // yielding a truncated/arbitrary user_id.
                auto const parsed = canonicaljson::parse_lossless(envelope.content_json);
                auto const* root = parsed.error == canonicaljson::ParseError::none
                                       ? std::get_if<canonicaljson::Object>(&parsed.value.storage())
                                       : nullptr;
                auto const* room_id_ptr = root == nullptr ? nullptr : object_member_as_string(*root, "room_id");
                auto const* user_id_ptr = root == nullptr ? nullptr : object_member_as_string(*root, "user_id");
                if (room_id_ptr == nullptr || user_id_ptr == nullptr || room_id_ptr->empty() || user_id_ptr->empty())
                {
                    return {federation::EduDispositionStatus::rejected_invalid, "missing room_id or user_id"};
                }
                auto const* typing_ptr = object_member_as_bool(*root, "typing");
                auto const typing = typing_ptr != nullptr && *typing_ptr;
                auto const& room_id = *room_id_ptr;
                auto const& user_id = *user_id_ptr;
                // Spec: the EDU sender's own homeserver must be the one
                // reporting the user's typing state (SS API #edus) — a
                // remote origin claiming a user_id on a different domain is
                // a cross-origin identity spoof (#425).
                if (!user_belongs_to_origin(user_id, envelope.origin))
                {
                    return {federation::EduDispositionStatus::rejected_invalid,
                            "user_id domain does not match envelope origin"};
                }
                // The dispatcher calls this sink without runtime.mutex, while the
                // typing-expiry job and the client typing route scan and erase
                // typing_users under it (R13, ADR-0199). Every read and write of
                // runtime state below happens under the lock; none of it blocks.
                auto const guard = RuntimeLock{rt->mutex};
                // 0.12.5 audit, finding 12: bound what a peer can put here. The
                // primary bound is membership — this server has no use for
                // typing state in a room it is not in, and without the check a
                // peer could mint an entry for any room_id it invented.
                if (!room_has_local_membership(*rt, room_id))
                {
                    return {federation::EduDispositionStatus::rejected_invalid,
                            "typing EDU for a room this server has no membership in"};
                }
                // Spec, Server-Server API "Typing Notifications": a receiving server "should verify
                // that the user is in the room and belongs to the server sending the EDU"; "Server
                // Access Control Lists (ACLs)": ACLs apply to m.typing and an EDU from a denied
                // server MUST be ignored (F-55). The dispatcher checks the ACL once, but a worker
                // relay carries content the worker chose, so it is judged here, at the mutation
                // boundary, as the receipt case does. An ignored EDU is accepted, not an error: a
                // transaction may carry EDUs of other rooms and users.
                if (!user_is_joined_in_room(*rt, room_id, user_id) ||
                    !federation::room_server_acl_allows(rt->database.persistent_store, room_id, envelope.origin))
                {
                    return {federation::EduDispositionStatus::accepted, {}};
                }
                auto const previous_users = current_typing_users_in_room(*rt, room_id);
                auto existing = std::ranges::find_if(rt->typing_users, [&](auto const& t) {
                    return t.room_id == room_id && t.user_id == user_id;
                });
                if (typing)
                {
                    // The EDU carries no timeout: the typing lasts federation_typing_timeout
                    // from this EDU, and the sender's next refresh extends it (R13, ADR-0199).
                    auto const expires_at = std::chrono::steady_clock::now() + federation_typing_timeout;
                    if (existing != rt->typing_users.end())
                    {
                        existing->typing = true;
                        existing->expires_at = expires_at;
                    }
                    else
                    {
                        // Backstop for a peer that is a legitimate member of a
                        // very large room. Typing state is ephemeral, so the
                        // oldest entry is already the least useful one. Only a
                        // remote user's entry is evicted (F-55): the table is
                        // shared with this server's own users, and a peer must
                        // not be able to clear their typing. With none to
                        // evict, the new entry is dropped.
                        if (rt->typing_users.size() >= max_inbound_typing_entries)
                        {
                            auto const& local_server = rt->config.server().server_name;
                            auto const oldest_remote =
                                std::ranges::find_if(rt->typing_users, [&local_server](auto const& entry) {
                                    return server_name_from_user_id(entry.user_id) != local_server;
                                });
                            if (oldest_remote == rt->typing_users.end())
                            {
                                return {federation::EduDispositionStatus::accepted, {}};
                            }
                            rt->typing_users.erase(oldest_remote);
                        }
                        rt->typing_users.push_back({room_id, user_id, true, std::uint64_t{0U}, expires_at});
                    }
                    wake_typing_expiry(*rt);
                }
                else
                {
                    if (existing != rt->typing_users.end())
                    {
                        rt->typing_users.erase(existing);
                    }
                }
                auto const room_stream_id = update_room_typing_stream_id_if_changed(*rt, room_id, previous_users);
                if (room_stream_id != std::uint64_t{0U} && rt->sync_notifier != nullptr)
                {
                    rt->sync_notifier->publish(visible_stream_position(rt->database),
                                               rt->database.persistent_store.next_sync_stream_id);
                }
                return {federation::EduDispositionStatus::accepted, {}};
            }
            case federation::EduType::receipt: {
                auto const guard = RuntimeLock{rt->mutex};
                auto const parsed = canonicaljson::parse_lossless(envelope.content_json);
                auto const* root = std::get_if<canonicaljson::Object>(&parsed.value.storage());
                if (parsed.error != canonicaljson::ParseError::none || root == nullptr)
                {
                    return {federation::EduDispositionStatus::rejected_invalid, "receipt content must be an object"};
                }
                auto rooms_looked_at = std::size_t{0U};
                auto users_looked_at = std::size_t{0U};
                auto receipt_budget_spent = false;
                auto accepted = std::vector<database::PersistentReceipt>{};
                // One ACL step budget for the whole EDU, however many rooms it names (ADR-0653).
                auto acl_budget = federation::ServerAclBudget{};
                for (auto const& room_member : *root)
                {
                    // A peer chooses how many rooms and users the EDU names; only so many are looked at, and the
                    // rest dropped, as m.presence does (ADR-0603).
                    if (receipt_budget_spent || rooms_looked_at == max_inbound_receipt_rooms_per_edu)
                    {
                        receipt_budget_spent = true;
                        break;
                    }
                    ++rooms_looked_at;
                    // 0.12.5 audit, finding 13: skip rooms this server holds no
                    // membership in. Skipping rather than rejecting the whole
                    // EDU: a receipt transaction legitimately batches several
                    // rooms, and one stale room_id must not discard the rest.
                    if (!room_has_local_membership(*rt, room_member.key) ||
                        !federation::room_server_acl_allows(rt->database.persistent_store, room_member.key,
                                                            envelope.origin, acl_budget))
                    {
                        // FED-8: receipts are keyed by room, not a top-level
                        // room_id. Check the authenticated origin before any
                        // receipt or stream mutation, including worker relays.
                        continue;
                    }
                    auto const* receipt_types = std::get_if<canonicaljson::Object>(&room_member.value->storage());
                    if (receipt_types == nullptr)
                    {
                        return {federation::EduDispositionStatus::rejected_invalid,
                                "receipt room entry must be an object"};
                    }
                    for (auto const& receipt_type_member : *receipt_types)
                    {
                        // Spec (S-S API, m.receipt): "only a single <receipt_type> should be
                        // used: m.read. m.read.private MUST NOT appear in this federated
                        // m.receipt EDU." Any other type from a peer is dropped, not stored, so
                        // a remote server can neither plant a private or fully-read receipt nor
                        // grow the receipt table with invented types (CSAZ-4).
                        if (receipt_type_member.key != "m.read")
                        {
                            continue;
                        }
                        auto const* users = std::get_if<canonicaljson::Object>(&receipt_type_member.value->storage());
                        if (users == nullptr)
                        {
                            return {federation::EduDispositionStatus::rejected_invalid,
                                    "receipt type entry must be an object"};
                        }
                        for (auto const& user_member : *users)
                        {
                            if (users_looked_at == max_inbound_receipt_users_per_edu)
                            {
                                receipt_budget_spent = true;
                                break;
                            }
                            ++users_looked_at;
                            // FED-8: the receipt subject must be a joined member
                            // of this room. Invited, knocked, left or banned users
                            // cannot legitimately update read receipts, so this
                            // per-subject drop prevents a peer from using a
                            // receipt EDU to probe or influence non-member state.
                            if (!user_is_joined_in_room(*rt, room_member.key, user_member.key))
                            {
                                continue;
                            }
                            if (!user_belongs_to_origin(user_member.key, envelope.origin))
                            {
                                return {federation::EduDispositionStatus::rejected_invalid,
                                        "receipt user_id must belong to the sending origin"};
                            }
                            auto const* receipt = std::get_if<canonicaljson::Object>(&user_member.value->storage());
                            if (receipt == nullptr)
                            {
                                return {federation::EduDispositionStatus::rejected_invalid,
                                        "receipt user entry must be an object"};
                            }
                            auto const* event_ids = object_member_as_array(*receipt, "event_ids");
                            if (event_ids == nullptr || event_ids->empty())
                            {
                                return {federation::EduDispositionStatus::rejected_invalid,
                                        "receipt event_ids must be a non-empty array"};
                            }
                            auto const* first_event_id = std::get_if<std::string>(&event_ids->front().storage());
                            if (first_event_id == nullptr || first_event_id->empty())
                            {
                                return {federation::EduDispositionStatus::rejected_invalid,
                                        "receipt event_ids entries must be strings"};
                            }
                            // Appendices, "Event IDs": at most 255 bytes. An event ID of the wrong
                            // shape or size is ignored, not stored, shown to the room's members or
                            // sent on (F-53); the rest of the EDU is still handled.
                            if (!events::event_id_is_acceptable_in_receipt(*first_event_id))
                            {
                                continue;
                            }
                            auto const* data = object_member_as_object(*receipt, "data");
                            auto const* ts_value = data == nullptr ? nullptr : object_member_as_int(*data, "ts");
                            auto const ts =
                                ts_value != nullptr && *ts_value > 0 ? static_cast<std::uint64_t>(*ts_value) : 0U;
                            // Spec (S-S API, Receipts): the user entry's data is "<content (ts &
                            // thread_id, currently)>". A receipt without thread_id is unthreaded.
                            auto thread_id = std::string{};
                            if (auto const* thread_value =
                                    data == nullptr ? nullptr : object_member(*data, "thread_id");
                                thread_value != nullptr)
                            {
                                auto const* thread_string = std::get_if<std::string>(&thread_value->storage());
                                // `main` or a thread root's event ID, and the appendices cap an
                                // event ID at 255 bytes.
                                if (thread_string == nullptr || thread_string->empty() ||
                                    thread_string->size() > max_receipt_thread_id_bytes)
                                {
                                    return {federation::EduDispositionStatus::rejected_invalid,
                                            "receipt thread_id must be a non-empty string of at most 255 bytes"};
                                }
                                // `main` or an event ID (NUL, which no database text can hold, is neither). Only
                                // this receipt is dropped, as for an event ID of the wrong shape.
                                if (*thread_string != "main" &&
                                    !events::event_id_is_acceptable_in_receipt(*thread_string))
                                {
                                    continue;
                                }
                                thread_id = *thread_string;
                            }
                            auto incoming = database::PersistentReceipt{};
                            incoming.room_id = room_member.key;
                            incoming.receipt_type = receipt_type_member.key;
                            incoming.user_id = user_member.key;
                            incoming.event_id = *first_event_id;
                            incoming.ts = ts;
                            incoming.thread_id = std::move(thread_id);
                            accepted.push_back(std::move(incoming));
                        }
                    }
                }
                // The EDU's accepted receipts are committed in ONE transaction, with the oldest remote rows evicted
                // in it when the table passes its cap (0.12.5 audit, finding 13; ADR-0652). A local user's receipts
                // are never evicted: they are that user's unread state, and a peer must not be able to mark rooms
                // unread for them. A batch that cannot be committed is not kept: it is ephemeral data the peer has
                // already been told was accepted, and the next receipt from each user replaces it in any case.
                if (database::store_receipts(rt->database.persistent_store, accepted, max_inbound_receipt_entries))
                {
                    for (auto const& stored : accepted)
                    {
                        queue_appservice_receipt(*rt, stored);
                    }
                }
                if (receipt_budget_spent)
                {
                    log_diagnostic("federation.edu.receipt.truncated",
                                   {
                                       {"origin", envelope.origin,                                   false},
                                       {"rooms",  std::to_string(max_inbound_receipt_rooms_per_edu), false},
                                       {"users",  std::to_string(max_inbound_receipt_users_per_edu), false}
                    },
                                   observability::LogEventSeverity::warning);
                }
                if (rt->sync_notifier != nullptr)
                {
                    rt->sync_notifier->publish(visible_stream_position(rt->database),
                                               rt->database.persistent_store.next_sync_stream_id);
                }
                return {federation::EduDispositionStatus::accepted, {}};
            }
            case federation::EduType::presence:
                // The sink runs without runtime.mutex. Binding each entry to the sending origin, the bounds, the
                // interest check, the row writes and the wake-up of waiting syncs (both under the mutex) are all in
                // accept_inbound_presence.
                return accept_inbound_presence(*rt, envelope.origin, envelope.content_json);
            case federation::EduType::direct_to_device: {
                auto const enqueue_result =
                    enqueue_direct_to_device_messages(*rt, envelope.origin, envelope.content_json);
                if (enqueue_result.memory_unavailable)
                {
                    // Not accepted: these can be room keys, and the sender tries again (ADR-0910).
                    return {federation::EduDispositionStatus::memory_unavailable,
                            "no memory to read the direct_to_device content now"};
                }
                if (enqueue_result.rate_limited)
                {
                    // Not accepted either, for the same reason (ADR-0961).
                    return {federation::EduDispositionStatus::rate_limited,
                            "too many to-device deliveries from this server"};
                }
                if (enqueue_result.dropped_oversized > 0U)
                {
                    log_diagnostic("federation.edu.direct_to_device.oversized_dropped",
                                   {
                                       {"origin",  envelope.origin,                                  false},
                                       {"dropped", std::to_string(enqueue_result.dropped_oversized), false}
                    },
                                   observability::LogEventSeverity::warning);
                }
                if (enqueue_result.sender_not_on_origin || enqueue_result.invalid_message_id ||
                    enqueue_result.invalid_message_type)
                {
                    // Whole EDU dropped; the transaction itself still succeeds
                    // (EDUs are best-effort).
                    log_diagnostic("federation.edu.direct_to_device.dropped",
                                   {
                                       {"origin", envelope.origin,                                    false},
                                       {"reason",
                                        enqueue_result.sender_not_on_origin ? "sender_not_on_origin"
                                        : enqueue_result.invalid_message_id ? "invalid_message_id"
                                                                            : "invalid_message_type",
                                        false                                                              },
                    },
                                   observability::LogEventSeverity::warning);
                    if (enqueue_result.sender_not_on_origin)
                    {
                        return {federation::EduDispositionStatus::rejected_invalid,
                                "direct_to_device sender must belong to the sending origin"};
                    }
                    if (enqueue_result.invalid_message_id)
                    {
                        return {federation::EduDispositionStatus::rejected_invalid,
                                "direct_to_device message_id must be 1 to 32 codepoints"};
                    }
                    return {federation::EduDispositionStatus::rejected_invalid,
                            "direct_to_device message_type must be 1 to 255 bytes without NUL"};
                }
                if (enqueue_result.replay)
                {
                    // Idempotent: the first delivery already happened.
                    return {federation::EduDispositionStatus::accepted, {}};
                }
                if (enqueue_result.truncated || enqueue_result.skipped_non_local != 0U)
                {
                    log_diagnostic("federation.edu.direct_to_device.partial",
                                   {
                                       {"origin",            envelope.origin,                                  false},
                                       {"skipped_non_local", std::to_string(enqueue_result.skipped_non_local), false},
                                       {"truncated",         enqueue_result.truncated ? "true" : "false",      false},
                    },
                                   observability::LogEventSeverity::warning);
                }
                if (rt->sync_notifier != nullptr)
                {
                    // Read under runtime.mutex, which the enqueue above took and released.
                    auto const guard = RuntimeLock{rt->mutex};
                    rt->sync_notifier->publish(visible_stream_position(rt->database),
                                               rt->database.persistent_store.next_sync_stream_id);
                }
                // A targeted device whose message did not persist is a lost
                // E2EE room-key share, not a benign no-op. Reporting
                // "accepted" regardless used to hide store failures
                // entirely: edu_dispatched still incremented, edu_dropped
                // never did, and nothing in any log said a share was lost
                // (#464). targeted == 0 (an empty/no-op messages map) still
                // reports accepted — there was nothing to fail.
                if (enqueue_result.stored < enqueue_result.targeted)
                {
                    log_diagnostic("federation.edu.direct_to_device.store_incomplete",
                                   {
                                       {"origin",   envelope.origin,                         false},
                                       {"targeted", std::to_string(enqueue_result.targeted), false},
                                       {"stored",   std::to_string(enqueue_result.stored),   false},
                    },
                                   observability::LogEventSeverity::warning);
                    return {federation::EduDispositionStatus::rejected_invalid,
                            "direct_to_device store incomplete: " + std::to_string(enqueue_result.stored) + "/" +
                                std::to_string(enqueue_result.targeted) + " devices stored"};
                }
                return {federation::EduDispositionStatus::accepted, {}};
            }
            // m.device_list_update (a device changed) and m.signing_key_update
            // (the user's cross-signing keys changed) both mean the same thing
            // to a local client: that remote user's keys must be re-queried.
            // The update is applied to the remote device-list cache first (ADR-0561):
            // one that changes nothing a client sees is not reported again.
            case federation::EduType::device_list_update:
            case federation::EduType::signing_key_update: {
                auto const parsed = canonicaljson::parse_lossless(envelope.content_json);
                auto const* root = std::get_if<canonicaljson::Object>(&parsed.value.storage());
                if (parsed.error != canonicaljson::ParseError::none || root == nullptr)
                {
                    return {federation::EduDispositionStatus::rejected_invalid,
                            envelope.edu_type + " content must be an object"};
                }
                auto const* user_id = object_member_as_string(*root, "user_id");
                if (user_id == nullptr || !user_belongs_to_origin(*user_id, envelope.origin))
                {
                    return {federation::EduDispositionStatus::rejected_invalid,
                            envelope.edu_type + " user_id must belong to the sending origin"};
                }
                // The sink runs without runtime.mutex: room membership, the device-list
                // changes and the visible stream position are all read and written under it.
                auto const guard = RuntimeLock{rt->mutex};
                if (!user_id->empty())
                {
                    // Audit FED-7. Only a local user who shares a joined room
                    // with the subject has any reason to re-fetch their keys.
                    // Recording a row for every local user let one peer write
                    // (local users) rows per EDU. All rows for this EDU go to
                    // the store as one batch: one stream position, one commit.
                    // A repeat replaces the pair's earlier row, so the table is
                    // bounded by observers x subjects that share a room.
                    auto observers = local_users_sharing_a_joined_room_with(*rt, *user_id);
                    auto& device_lists = rt->remote_device_lists;
                    if (observers.empty())
                    {
                        // Nobody here shares a room with them, so no later update need reach this server.
                        device_lists.erase(*user_id);
                    }
                    else if (envelope.type == federation::EduType::device_list_update)
                    {
                        auto const update = federation::parse_remote_device_list_update(*root);
                        if (!update.has_value())
                        {
                            device_lists.mark_stale(*user_id);
                        }
                        else if (device_lists.apply_update(*update) == federation::RemoteDeviceListOutcome::unchanged)
                        {
                            return {federation::EduDispositionStatus::accepted, {}};
                        }
                    }
                    else
                    {
                        // The next fill reads the cross-signing keys with the devices, through one reader.
                        device_lists.mark_stale(*user_id);
                    }
                    auto changes = std::vector<database::PersistentDeviceListChange>{};
                    for (auto& observer : observers)
                    {
                        auto change = database::PersistentDeviceListChange{};
                        change.observer_user_id = std::move(observer);
                        change.subject_user_id = *user_id;
                        change.change_type = "changed";
                        changes.push_back(std::move(change));
                    }
                    if (!changes.empty())
                    {
                        std::ignore =
                            database::record_device_list_changes(rt->database.persistent_store, std::move(changes));
                    }
                }
                if (rt->sync_notifier != nullptr)
                {
                    rt->sync_notifier->publish(visible_stream_position(rt->database),
                                               rt->database.persistent_store.next_sync_stream_id);
                }
                return {federation::EduDispositionStatus::accepted, {}};
            }
            default:
                return {federation::EduDispositionStatus::dropped_unknown_type, "unhandled EDU type"};
            }
        };

        runtime.federation.membership_template_provider = [rt](federation::FederationEndpoint endpoint,
                                                               std::string_view room_id, std::string_view user_id,
                                                               std::vector<std::string> const& supported_versions)
            -> std::optional<federation::MembershipEventTemplate> {
            // Reads room state and the event graph, which the membership
            // acceptor and ingest paths write under rt->mutex (recursive, so
            // safe from the worker-relay handler too). No network I/O here.
            auto const guard = RuntimeLock{rt->mutex};
            auto const& store = rt->database.persistent_store;
            auto const room_it = std::ranges::find_if(store.rooms, [&room_id](database::PersistentRoom const& r) {
                return r.room_id == room_id;
            });
            if (room_it == store.rooms.end())
            {
                return std::nullopt;
            }
            auto const room_version = room_version_from_store(store, room_id);

            // If the joining server advertised which versions it supports, verify
            // the room's actual version is among them. Fall back to lower versions
            // only if the remote explicitly supports them; we never downgrade a room.
            if (!supported_versions.empty() &&
                std::ranges::find(supported_versions, room_version) == supported_versions.end())
            {
                // Signal M_INCOMPATIBLE_ROOM_VERSION so the remote can inform its user.
                auto err = canonicaljson::Object{};
                err.push_back(canonicaljson::make_member(
                    "errcode", canonicaljson::Value{std::string{"M_INCOMPATIBLE_ROOM_VERSION"}}));
                err.push_back(canonicaljson::make_member(
                    "error", canonicaljson::Value{std::string{
                                 "Your homeserver does not support the features required to join this room"}}));
                err.push_back(canonicaljson::make_member("room_version", canonicaljson::Value{room_version}));
                auto tmpl = federation::MembershipEventTemplate{};
                tmpl.room_version = room_version;
                tmpl.reason = canonicaljson::serialize_canonical(canonicaljson::Value{std::move(err)}).output;
                return tmpl;
            }

            auto tmpl = federation::MembershipEventTemplate{};
            tmpl.room_id = std::string{room_id};
            tmpl.user_id = std::string{user_id};
            tmpl.room_version = room_version;
            tmpl.origin = rt->config.server().server_name;
            tmpl.origin_server_ts = static_cast<std::int64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                                  std::chrono::system_clock::now().time_since_epoch())
                                                                  .count());
            if (endpoint == federation::FederationEndpoint::make_join)
            {
                tmpl.membership = "join";
            }
            else if (endpoint == federation::FederationEndpoint::make_leave)
            {
                tmpl.membership = "leave";
            }
            else
            {
                tmpl.membership = "knock";
            }
            // Populate auth_events: m.room.power_levels, the user's current
            // membership (e.g. their invite event), and m.room.join_rules for a
            // join or knock only — auth events selection names join_rules for
            // join, invite and knock, and auth rule 3.2 rejects a leave that
            // carries it. For room versions < 12, m.room.create is also included.
            // In room version 12 (MSC4291 / create_event_is_room_id) the create
            // event is the room ID itself and MUST NOT appear in any event's
            // auth_events — Synapse asserts this and crashes with 500 if it does.
            auto const* version_policy = rooms::find_room_version_policy(room_version);
            auto const include_create_in_auth = version_policy == nullptr || !version_policy->create_event_is_room_id;
            // Four lookups by key in the state index (ADR-0344, F-19), each costing one hash probe:
            // never a pass over the state of every room, which this request would pay for under
            // runtime.mutex whatever the room is.
            auto const add_auth_event = [&](std::string_view type, std::string_view state_key) {
                auto id = database::find_current_state_event_id(store, room_id, type, state_key);
                if (id.has_value() && !id->empty())
                {
                    tmpl.auth_events.push_back(std::move(*id));
                }
            };
            if (include_create_in_auth)
            {
                add_auth_event("m.room.create", {});
            }
            if (tmpl.membership != "leave")
            {
                add_auth_event("m.room.join_rules", {});
            }
            add_auth_event("m.room.power_levels", {});
            add_auth_event("m.room.member", user_id);
            // The room's stored tips, as for a local event (ADR-0318). Only accepted events become
            // tips, and the selection stops at the room version's limit. A room with none has nothing
            // a joiner can build on, and an empty prev_events would detach the join from the room's graph.
            tmpl.prev_events = forward_extremities_for_new_event(store, room_id);
            if (tmpl.prev_events.empty())
            {
                return std::nullopt;
            }
            tmpl.depth = static_cast<std::int64_t>(depth_after_prev_events(store, tmpl.prev_events));
            auto content_obj = canonicaljson::Object{};
            // Audit R04 (ADR-0185). server-server-api.md "Restricted rooms": "A
            // resident server processing a request to join a restricted room
            // must ensure that the joining server satisfies at least one of the
            // conditions specified by m.room.join_rules", refusing with 400
            // M_UNABLE_TO_AUTHORISE_JOIN / M_UNABLE_TO_GRANT_JOIN or 403
            // M_FORBIDDEN. When a condition holds, the template names a user of
            // this server who can invite (`join_authorised_via_users_server`,
            // GET /make_join 200 response: "An arbitrary user ID belonging to
            // the resident server in the room being joined that is able to
            // issue invites to other users"), and auth events selection names
            // that user's m.room.member event.
            if (endpoint == federation::FederationEndpoint::make_join)
            {
                auto const decision = decide_restricted_join(store, room_id, user_id, rt->config.server().server_name);
                if (decision.verdict == RestrictedJoinVerdict::authorised)
                {
                    content_obj.push_back(canonicaljson::make_member("join_authorised_via_users_server",
                                                                     canonicaljson::Value{decision.authorising_user}));
                    if (std::ranges::find(tmpl.auth_events, decision.authorising_member_event_id) ==
                        tmpl.auth_events.end())
                    {
                        tmpl.auth_events.push_back(decision.authorising_member_event_id);
                    }
                }
                else if (decision.verdict != RestrictedJoinVerdict::not_restricted &&
                         decision.verdict != RestrictedJoinVerdict::already_permitted)
                {
                    auto refused = federation::MembershipEventTemplate{};
                    refused.room_version = room_version;
                    refused.error_status = restricted_join_refusal_status(decision.verdict);
                    refused.reason = matrix_error(restricted_join_refusal_errcode(decision.verdict), decision.reason);
                    return refused;
                }
            }
            content_obj.push_back(
                canonicaljson::make_member("membership", canonicaljson::Value{std::string{tmpl.membership}}));
            auto const serialized = canonicaljson::serialize_canonical(canonicaljson::Value{std::move(content_obj)});
            tmpl.content_json = serialized.output;
            return tmpl;
        };

        runtime.federation.membership_acceptor =
            [rt](federation::FederationEndpoint endpoint, std::string_view room_id, std::string_view event_id,
                 federation::InboundPduEnvelope const& envelope) -> federation::MembershipAcceptResult {
            // Locking: this callback mutates store.rooms/state/events and the
            // stream-ordering/sync-stream-id counters, so it needs rt->mutex held.
            // It is invoked from two call sites with different locking states:
            //   - the direct path (handle_federation_http_request) releases
            //     rt->mutex before dispatching into federation::InboundRequest.cpp;
            //   - the worker-relay path (WorkerPool.cpp's
            //     handle_membership_ingest_request) already holds rt->mutex when
            //     it calls this callback.
            // rt->mutex is recursive (RuntimeMutex), so acquiring it here is safe in
            // both cases (fresh lock or reentrant re-lock on the same thread).
            // Deliberately taking only the global mutex, not a room stripe mutex:
            // ingest_pdu_event documents a stripe-then-global lock order, and
            // taking a stripe while the worker-relay path already holds the
            // global mutex would acquire them in the reverse order — a classic
            // lock-order inversion that can deadlock against a concurrent
            // ingest_pdu_event call for the same room. There is no in-flight
            // network I/O under this lock (unlike outbound calls elsewhere in
            // this file), so holding the global mutex for the whole callback
            // does not risk blocking on a remote round trip.
            auto guard = RuntimeLock{rt->mutex};
            auto& store = rt->database.persistent_store;
            auto const room_it = std::ranges::find_if(store.rooms, [&room_id](database::PersistentRoom const& r) {
                return r.room_id == room_id;
            });
            if (room_it == store.rooms.end())
            {
                return {false, 404U, "room not found", {}, {}};
            }
            // F-12 (ADR-0591): admission first, before anything is stored or any state is read for an
            // answer. The one gate the direct path and main's side of the worker relay share.
            if (auto const refusal = membership_admission_refusal(*rt, endpoint, room_id, envelope);
                refusal.has_value())
            {
                return *refusal;
            }
            if (auto const refusal = membership_agreement_refusal(endpoint, room_id, event_id, envelope);
                refusal.has_value())
            {
                return *refusal;
            }
            // An event this server already stored is answered again, not judged again (F-23): the server
            // that sent it may not have received the first answer (a lost response, a retry). It is
            // answered only when it was accepted AND is still the sender's current membership (F-10,
            // ADR-0591): a join the user has since left, or that a ban has since replaced, gets no state.
            // The answer is the room's current state, as the first answer was, never the state at the
            // join's prev_events, which date from make_join and may predate a ban (ADR-0372). The event is
            // not stored or sent on a second time.
            if (auto const stored_event = store.events.find_in_room(room_id, envelope.event_id);
                stored_event != store.events.end())
            {
                if (stored_event->status == "rejected")
                {
                    return {
                        false, 403U, "event auth denied: the event was rejected when it was first received", {}, {}};
                }
                // An event an earlier version stored without its bookkeeping is finished first (ADR-0953).
                if (!finish_stored_event(*rt, envelope.event_id))
                {
                    return {false, 503U, "the event's state could not be stored; retry", {}, {}};
                }
                auto const current_membership_id =
                    database::find_current_state_event_id(store, room_id, "m.room.member", envelope.sender);
                if (stored_event->status != "accepted" || !current_membership_id.has_value() ||
                    *current_membership_id != envelope.event_id)
                {
                    return {false, 403U, "event auth denied: the event is not the sender's current membership", {}, {}};
                }
                auto const resent_version = room_version_from_store(store, room_id);
                if (endpoint == federation::FederationEndpoint::send_leave)
                {
                    return {true, 200U, {}, {}, {}, resent_version, stored_event->json, {}};
                }
                if (endpoint == federation::FederationEndpoint::send_knock)
                {
                    return {true,
                            200U,
                            {},
                            {},
                            {},
                            resent_version,
                            stored_event->json,
                            stripped_state_pdus(store, room_id)};
                }
                {
                    auto const* const resent_policy = rooms::find_room_version_policy(resent_version);
                    if (resent_policy == nullptr)
                    {
                        return {false, 400U, "unknown room version", {}, {}};
                    }
                    auto const answer_limits = send_join_answer_limits(rt->config);
                    // A resend must not pay for what no answer can use (ADR-0624).
                    if (send_join_answer_known_not_to_fit(*rt, room_id, envelope.omit_members, answer_limits))
                    {
                        return {false, 503U, std::string{send_join_answer_too_large_reason}, {}, {}};
                    }
                    auto before_join = rt->send_join_plan_cache->membership_before(room_id, envelope.event_id);
                    if (!before_join.has_value())
                    {
                        // A read: the sender decides how often it runs (ADR-0365). The answer is remembered, because
                        // the state before a stored event never changes.
                        auto const state_before_join =
                            compute_state_before(store, room_id, *resent_policy, stored_event->prev_event_ids,
                                                 federation::state_read_resolution_limits());
                        if (!state_before_join.ok)
                        {
                            return {false, 503U, "the state before the join is not available here; retry", {}, {}};
                        }
                        auto const before_row = std::ranges::find_if(
                            state_before_join.state,
                            [&envelope](database::PersistentStateGroupStateEntry const& entry) {
                                return entry.event_type == "m.room.member" && entry.state_key == envelope.sender;
                            });
                        before_join =
                            before_row != state_before_join.state.end() ? before_row->event_id : std::string{};
                        rt->send_join_plan_cache->remember_membership_before(room_id, envelope.event_id, *before_join);
                    }
                    auto resent_plan = plan_send_join_answer_cached(
                        *rt, room_id, envelope.sender, SendJoinResend{envelope.event_id, *before_join},
                        stored_event->auth_event_ids, envelope.omit_members, answer_limits);
                    if (!send_join_answer_fits(resent_plan, answer_limits))
                    {
                        return {false, 503U, std::string{send_join_answer_too_large_reason}, {}, {}};
                    }
                    auto answer = collect_send_join_answer(store, room_id, resent_plan);
                    return {true,
                            200U,
                            {},
                            std::move(answer.auth_chain_json),
                            std::move(answer.state_json),
                            resent_version,
                            stored_event->json,
                            {},
                            resent_plan.members_omitted,
                            std::move(resent_plan.servers_in_room)};
                }
            }
            // M-01: evaluate the room's authorization rules before any part of
            // this event reaches the store. The Ed25519 signature and
            // content-hash checks in federation/InboundRequest.cpp already ran
            // before this callback, but they establish only WHO signed the
            // event — never whether that sender is permitted to make this
            // membership transition. Without this gate a remote server holding
            // any valid signing key can join a user into an invite-only room,
            // or move a membership it has no power level to move, just by
            // presenting a correctly signed PDU.
            //
            // This mirrors the equivalent gate in ingest_pdu_event() below,
            // which guards the ordinary /send transaction path. The two paths
            // must stay in step: a rule enforced on only one of them is not
            // enforced at all, because send_join reaches the same store.
            //
            // Spec: docs/matrix-v1.19-spec/server-server-api.md#authorization-rules
            //
            // room_policy is hoisted out of this block (rather than scoped
            // to it, as originally written) because the ADR-0064 state-
            // before computation below also needs it.
            rooms::RoomVersionPolicy const* room_policy = nullptr;
            // ADR-0064 phase B2: the receipt outcome for this membership PDU,
            // decided in the spec's order exactly as ingest_pdu_event does.
            // Unlike a PDU of a /send transaction, a rejected or soft-failed
            // event of send_join, send_leave or send_knock is refused and never
            // stored (F-10, F-12, ADR-0591): the spec's Rejection and Soft
            // failure rules describe events a server takes into its DAG, and
            // answering the request with the 403 the spec lists for send_join
            // and send_knock means this server never takes the event.
            enum class MembershipReceiptOutcome : std::uint8_t
            {
                accepted,
                rejected,
                soft_failed,
            };
            auto outcome = MembershipReceiptOutcome::accepted;
            auto outcome_reason = std::string{};
            auto stored_json = envelope.json;
            // The redacted-or-original PDU and the third-party-invite token,
            // carried out of the block below for the state-before and
            // current-state checks that follow it.
            auto membership_effective_pdu = canonicaljson::Value{};
            auto membership_third_party_token = std::string{};
            {
                auto const pdu_parsed = canonicaljson::parse_lossless(envelope.json);
                if (pdu_parsed.error != canonicaljson::ParseError::none)
                {
                    return {false, 400U, "invalid PDU JSON", {}, {}};
                }
                // FED-6 endpoint agreement ran before the resend branch (membership_agreement_refusal).
                // ADR-0583: a membership event builds on its own room only.
                if (database::find_event_in_other_room(store, room_id, envelope.prev_event_ids).has_value())
                {
                    return {
                        false, 400U, matrix_error("M_INVALID_PARAM", "a prev_event belongs to another room"), {}, {}};
                }
                // Prefer the room version recorded in m.room.create over the one
                // the envelope claims: the sender does not get to choose which
                // rule set its own event is judged by.
                auto room_version = room_version_from_store(store, room_id);
                room_policy = rooms::find_room_version_policy(room_version);
                if (room_policy == nullptr)
                {
                    return {false, 400U, "unknown room version", {}, {}};
                }
                // A join may be authorised by a third-party invite; the token in
                // content.third_party_invite.signed.token selects which
                // m.room.third_party_invite state event applies. Extracted the
                // same way ingest_pdu_event does.
                auto const third_party_invite_token = [&]() -> std::string {
                    auto const* const pdu_obj = std::get_if<canonicaljson::Object>(&pdu_parsed.value.storage());
                    auto const* const content =
                        pdu_obj == nullptr ? nullptr : object_member_as_object(*pdu_obj, "content");
                    auto const* const third_party_invite =
                        content == nullptr ? nullptr : object_member_as_object(*content, "third_party_invite");
                    auto const* const signed_obj = third_party_invite == nullptr
                                                       ? nullptr
                                                       : object_member_as_object(*third_party_invite, "signed");
                    auto const* const token = signed_obj == nullptr ? nullptr : string_member(*signed_obj, "token");
                    return token == nullptr ? std::string{} : *token;
                }();
                // Step 3 (hash): a content-hash mismatch REDACTS the event and
                // processing continues with the redacted form, which is what
                // gets stored. It is never a rejection. Mirrors
                // ingest_pdu_event; see spec "Checks performed on receipt of a
                // PDU". The signature check already ran in InboundRequest.cpp.
                auto effective_pdu = pdu_parsed.value;
                if (!events::verify_pdu_content_hash(effective_pdu))
                {
                    auto redaction = events::redact_event(effective_pdu, *room_policy);
                    if (!redaction.error.empty())
                    {
                        return {false, 400U, "content hash mismatch and event could not be redacted", {}, {}};
                    }
                    effective_pdu = std::move(redaction.event);
                    auto const serialized = canonicaljson::serialize_canonical(effective_pdu);
                    if (serialized.error != canonicaljson::CanonicalJsonError::none)
                    {
                        return {false, 400U, "failed to serialize redacted event", {}, {}};
                    }
                    stored_json = serialized.output;
                }

                // Audit R04 (ADR-0185): a join naming one of this server's users
                // as join_authorised_via_users_server is one this server is asked
                // to authorise. PUT /send_join: "The resident server which owns
                // the provided user ID must have a valid signature on the event.
                // If the resident server is receiving the /send_join request, the
                // signature must be added before sending or persisting the event
                // to other servers." It signs only after checking, against its
                // own current state, that the user meets an allow condition and
                // the named user is joined with invite power ("Restricted
                // rooms"); otherwise it refuses without storing anything. Any
                // other membership naming our user is left unsigned, so the
                // auth rules reject it (rule 4.2.1).
                if (endpoint == federation::FederationEndpoint::send_join)
                {
                    auto const our_server = std::string{rt->config.server().server_name};
                    auto const authoriser = events::join_authorising_user(effective_pdu);
                    if (!authoriser.empty() && server_name_from_user_id(authoriser) == our_server)
                    {
                        auto const decision =
                            decide_restricted_join(store, room_id, envelope.sender, our_server, authoriser);
                        if (decision.verdict != RestrictedJoinVerdict::authorised)
                        {
                            auto const refusing = decision.verdict == RestrictedJoinVerdict::not_restricted ||
                                                          decision.verdict == RestrictedJoinVerdict::already_permitted
                                                      ? RestrictedJoinVerdict::forbidden
                                                      : decision.verdict;
                            auto const reason = refusing == decision.verdict
                                                    ? decision.reason
                                                    : std::string{"this join needs no authorisation from this server"};
                            return {false,
                                    restricted_join_refusal_status(refusing),
                                    matrix_error(restricted_join_refusal_errcode(refusing), reason),
                                    {},
                                    {}};
                        }
                        auto signed_join =
                            sign_invite_event(*rt, without_signatures_of(effective_pdu, our_server), room_policy->id);
                        if (!signed_join.has_value())
                        {
                            return {false, 500U, "failed to add this server's signature to the join", {}, {}};
                        }
                        auto parsed_signed = canonicaljson::parse_lossless(*signed_join);
                        if (parsed_signed.error != canonicaljson::ParseError::none)
                        {
                            return {false, 500U, "failed to read back the co-signed join", {}, {}};
                        }
                        effective_pdu = std::move(parsed_signed.value);
                        stored_json = std::move(*signed_join);
                    }
                }

                // Step 4: auth_events selection, then the auth rules against
                // the map those named events build.
                auto const selection_check = validate_auth_events_selection(
                    store, room_id, effective_pdu, *room_policy, envelope.event_type, envelope.sender,
                    envelope.state_key, third_party_invite_token, envelope.auth_event_ids);
                if (selection_check == AuthEventsSelectionCheck::unresolvable)
                {
                    return {
                        false, 400U, "an auth_event this PDU names has no recorded event; awaiting backfill", {}, {}};
                }
                if (selection_check == AuthEventsSelectionCheck::disallowed)
                {
                    outcome = MembershipReceiptOutcome::rejected;
                    outcome_reason = "auth_events selection is not permitted for this event";
                }
                if (outcome == MembershipReceiptOutcome::accepted && events::join_names_another_user(effective_pdu))
                {
                    outcome = MembershipReceiptOutcome::rejected; // ADR-0612
                    outcome_reason = "a join must be sent by the user joining";
                }
                if (outcome == MembershipReceiptOutcome::accepted)
                {
                    auto auth_events_map = build_auth_event_map_from_entries(
                        store, state_entries_from_named_events(store, envelope.auth_event_ids), envelope.sender,
                        envelope.state_key.value_or(std::string{}), envelope.event_type, third_party_invite_token,
                        events::join_authorising_user(effective_pdu));
                    // v12 (MSC4291): the create event is implicit in the room
                    // ID and MUST NOT be named in auth_events, so fill it from
                    // the room's recorded state — same as ingest_pdu_event.
                    if (room_policy->create_event_is_room_id &&
                        std::holds_alternative<std::nullptr_t>(auth_events_map.create.storage()))
                    {
                        auth_events_map.create = create_event_json_for_room(store, room_id);
                    }
                    auto const auth_events_decision =
                        events::authorize_event_against_auth_events(effective_pdu, *room_policy, auth_events_map);
                    if (!auth_events_decision.allowed)
                    {
                        outcome = MembershipReceiptOutcome::rejected;
                        outcome_reason =
                            "event auth denied against its own auth_events: " + auth_events_decision.reason;
                    }
                }
                membership_effective_pdu = std::move(effective_pdu);
                membership_third_party_token = third_party_invite_token;
            }
            // ADR-0064 phase B1: this is an inbound PDU (a remote server's
            // user joining/leaving/knocking on a room WE are resident in) —
            // the same trust boundary as ingest_pdu_event, so it gets the
            // same state-before treatment: fail closed rather than guess
            // when a prev_event has no recorded state group.
            auto state_before =
                compute_state_before(store, room_id, *room_policy, envelope.prev_event_ids,
                                     state_resolution_limits(rt->config.security().federation.state_resolution));
            if (!state_before.ok)
            {
                return {false, 400U, "no recorded state group for a prev_event; awaiting backfill", {}, {}};
            }

            // Steps 5 and 6: auth against the state immediately before the event, then against the room's current
            // (resolved) state, which is what stops a membership that references pre-ban history from evading the
            // ban. A membership either of them denies is refused below.
            if (outcome == MembershipReceiptOutcome::accepted)
            {
                auto judgement = judge_on_room_state(store, room_id, *room_policy, membership_effective_pdu, envelope,
                                                     membership_third_party_token, state_before);
                if (judgement.verdict != StateVerdict::accepted)
                {
                    outcome = judgement.verdict == StateVerdict::rejected ? MembershipReceiptOutcome::rejected
                                                                          : MembershipReceiptOutcome::soft_failed;
                    outcome_reason = std::move(judgement.reason);
                }
            }

            // The outcome gate (F-10, F-12, ADR-0591): nothing below runs for an event that was not
            // accepted. Nothing is stored, no stream ordering is taken, current state is not recomputed,
            // nothing is published to sync, the worker is not told, and no answer plan, state, auth chain
            // or knock_room_state is built.
            if (outcome != MembershipReceiptOutcome::accepted)
            {
                LOG_WARNING("Membership PDU refused on receipt and not stored; event_id=" + envelope.event_id +
                            " room_id=" + std::string{room_id} + " reason=" + outcome_reason);
                return membership_outcome_refusal(outcome_reason);
            }

            // A membership that could not become a tip would be stored and take no effect, and a resend
            // would be refused as not being current (ADR-0602). Refused here it is retryable with nothing
            // stored: a fresh make_join cites the current tips, and an event citing a tip is never refused.
            if (!event_may_become_forward_extremity(
                    store, room_id, envelope.sender, envelope.prev_event_ids, true,
                    state_resolution_limits(rt->config.security().federation.state_resolution)))
            {
                LOG_WARNING("Membership PDU refused: its server holds its share of the room's forward extremities; "
                            "room_id=" +
                            std::string{room_id} + " event_id=" + envelope.event_id);
                return {false, 503U, "the sending server holds too many of this room's forward extremities", {}, {}};
            }

            // What the answer to a send_join will hold, and whether it can be delivered, are
            // settled BEFORE the join is stored (F-23): a join stored and sent on to the room's
            // servers whose answer is then too big for the worker channel is committed but lost
            // to the server that sent it. Refused here the join is retryable (503) with nothing
            // stored, nothing sent on and no stream ordering taken. The state is the room's
            // current state, which does not yet hold the join. A rejected join is answered 403 and
            // needs no answer.
            auto answer_plan = SendJoinAnswerPlan{};
            if (endpoint == federation::FederationEndpoint::send_join)
            {
                auto const answer_limits = send_join_answer_limits(rt->config);
                answer_plan =
                    plan_send_join_answer_cached(*rt, room_id, envelope.sender, std::nullopt, envelope.auth_event_ids,
                                                 envelope.omit_members, answer_limits);
                if (!send_join_answer_fits(answer_plan, answer_limits))
                {
                    LOG_WARNING("send_join refused: the answer cannot be delivered; room_id=" + std::string{room_id} +
                                " event_id=" + envelope.event_id +
                                " projected_body_bytes=" + std::to_string(answer_plan.projected_body_bytes) +
                                " projected_frame_bytes=" + std::to_string(answer_plan.projected_frame_bytes) +
                                " omit_members=" + (envelope.omit_members ? "true" : "false"));
                    return {false, 503U, std::string{send_join_answer_too_large_reason}, {}, {}};
                }
            }

            auto event = database::PersistentEvent{};
            event.event_id = envelope.event_id;
            event.room_id = envelope.room_id;
            event.sender_user_id = envelope.sender;
            event.json = stored_json;
            event.depth = envelope.depth;
            event.stream_ordering = allocate_stream_ordering(rt->database);
            event.prev_event_ids = envelope.prev_event_ids;
            event.auth_event_ids = envelope.auth_event_ids;
            event.status = "accepted";
            auto const event_stream_ordering = event.stream_ordering;
            auto state = std::optional<database::PersistentStateEvent>{};
            if (envelope.state_key.has_value())
            {
                // Use envelope.event_id (the computed reference hash) rather
                // than the URL path event_id parameter. Both should be equal for
                // conformant peers, but deriving state from the envelope keeps
                // the stored state consistent with the stored event.
                state = database::PersistentStateEvent{envelope.room_id, envelope.event_type, *envelope.state_key,
                                                       envelope.event_id};
            }
            auto const accepted_event_id = event.event_id;
            // A rejected or soft-failed membership never reaches here, so it never flips the live
            // membership view: that is precisely what stops a join that
            // references pre-ban history from re-admitting a banned user.
            // DB-4: the row and invite change commit with the
            // event and its current_state row.
            auto membership = std::string{};
            if (envelope.event_type == "m.room.member" && envelope.state_key.has_value())
            {
                membership = std::string{events::extract_content_membership(membership_effective_pdu)};
            }
            auto projection = std::optional<database::MembershipProjection>{};
            if (!membership.empty())
            {
                projection = database::MembershipProjection{*envelope.state_key, membership, event_stream_ordering,
                                                            std::nullopt};
            }
            // ADR-0952: the event and all of its bookkeeping are one transaction, as in ingest_pdu_event. When it
            // fails nothing is stored, and the server that asked is told so and may ask again. runtime.mutex is held
            // throughout: this callback takes no room stripe.
            auto received = ReceivedEvent{};
            received.event = std::move(event);
            received.state = std::move(state);
            received.membership = std::move(projection);
            received.state_after =
                compute_state_after(state_before.state, accepted_event_id, envelope.event_type, envelope.state_key);
            received.state_before = std::move(state_before);
            received.becomes_extremity = true;
            received.recomputes_current_state = true;
            auto stored = store_received_event(
                store, *room_policy, std::move(received),
                state_resolution_limits(rt->config.security().federation.state_resolution), event_stream_ordering,
                [&store](std::vector<database::PreparedStatement> const& statements, bool) {
                    return database::commit_persistent_transaction(store, statements);
                });
            if (!stored)
            {
                log_event_not_stored("Membership PDU could not be stored; event_id=" + accepted_event_id +
                                     " room_id=" + std::string{room_id});
                return {false, 500U, "event persistence failed", {}, {}};
            }
            auto const recomputed_memberships = std::move(stored.membership_changes);
            auto const membership_changed = !membership.empty() || !recomputed_memberships.empty();
            if (!membership.empty())
            {
                // The roster and the device-list changes this membership causes (a remote
                // user's join or leave is `changed` or `left` for the local members).
                auto const server_already_in_room = joiner_server_already_in_room(*rt, room_id, *envelope.state_key);
                if (!apply_membership_to_roster(*rt, room_id, *envelope.state_key, membership))
                {
                    LOG_WARNING("Device-list change persistence failed after membership PDU was accepted; event_id=" +
                                accepted_event_id + " room_id=" + std::string{room_id});
                }
                if (membership == "join")
                {
                    broadcast_local_device_lists_to_remote_joiner(*rt, room_id, *envelope.state_key,
                                                                  server_already_in_room);
                }
            }
            apply_recomputed_memberships(*rt, room_id, recomputed_memberships);
            auto sync_stream_id = rt->database.persistent_store.next_sync_stream_id;
            if (membership_changed)
            {
                sync_stream_id = database::allocate_sync_stream_id(rt->database.persistent_store);
            }
            if (rt->sync_notifier != nullptr)
            {
                rt->sync_notifier->publish(visible_stream_position(rt->database), sync_stream_id);
            }
            // A federation worker usually accepted this request and relayed it here; it
            // answers the room's next make_join, make_leave or send_leave from its own
            // snapshot, which only this refreshes. Without it the worker's make_leave
            // template omitted a just-joined user's membership from auth_events, and the
            // worker then refused that user's leave against them.
            notify_room_changed(*rt, room_id);
            // Spec, "Joining Rooms": "The resident server must also send the event to other
            // servers participating in the room"; "Leaving Rooms (Rejecting Invites)": "The
            // resident server will then send the event to other servers in the room". Only the
            // stored copy goes (it may carry our co-signature), and not back to the server that
            // asked, which already has it. Runs with rt->mutex held, like the rest of this
            // callback, on both of its call paths; it enqueues only, with no network I/O.
            federate_accepted_membership_event(*rt, room_id, accepted_event_id, stored_json,
                                               server_name_from_user_id(envelope.sender));
            // Spec, Application Service API "Pushing events": every event in a room an application
            // service is interested in is sent to it. No transaction brings this event again (the
            // requesting server is excluded from the fan-out and a re-sent copy is answered
            // already_stored), so this is the one place it can be queued (F-51). It writes outbox
            // rows only, with no network I/O, so it is safe under rt->mutex. A rejected or
            // soft-failed event never reaches here.
            auto const member_event_target = envelope.event_type == "m.room.member" && envelope.state_key.has_value()
                                                 ? std::string_view{*envelope.state_key}
                                                 : std::string_view{};
            auto const appservice_room = std::ranges::find_if(rt->database.rooms, [&](LocalRoom const& candidate) {
                return candidate.room_id == room_id;
            });
            if (appservice_room != rt->database.rooms.end())
            {
                enqueue_appservice_delivery(*rt, *appservice_room, accepted_event_id, event_stream_ordering,
                                            envelope.sender, member_event_target);
            }
            else
            {
                enqueue_appservice_delivery(*rt, room_id, {}, accepted_event_id, event_stream_ordering, envelope.sender,
                                            member_event_target);
            }

            // The answer's events are copied out once, now that the join is accepted. Per Matrix
            // spec PUT /send_join the state is the room's state prior to the join event, which the
            // plan captured before the join was stored; the join itself is never in it.
            auto answer = endpoint == federation::FederationEndpoint::send_join
                              ? collect_send_join_answer(store, room_id, answer_plan)
                              : SendJoinAnswerEvents{};
            // Spec v1.19 PUT /send_knock: `knock_room_state` MUST contain the room's m.room.create, and
            // "all events listed MUST additionally be formatted according to the room version
            // specification": the stored signed PDUs of the stripped-state types, not stripped events.
            auto knock_room_state = endpoint == federation::FederationEndpoint::send_knock
                                        ? stripped_state_pdus(store, room_id)
                                        : std::vector<std::string>{};
            // The send_join v2 "event" field is "the membership event sent to
            // other servers by the resident server": the copy this server
            // accepted and stored — redacted after a hash mismatch (R06) and
            // carrying this server's signature when it authorised a
            // restricted join (R04) — never the raw request body.
            return {true,
                    200U,
                    {},
                    std::move(answer.auth_chain_json),
                    std::move(answer.state_json),
                    room_version_from_store(store, room_id),
                    stored_json,
                    std::move(knock_room_state),
                    answer_plan.members_omitted,
                    std::move(answer_plan.servers_in_room)};
        };

        runtime.federation.third_party_invite_exchanger =
            [rt](federation::ThirdPartyInviteExchange const& exchange,
                 std::string const& origin) -> federation::ThirdPartyInviteExchangeResult {
            // The caller is an authenticated server (X-Matrix), so its name is a bounded key for the ADR-0079 budget
            // the offer to the invited user's server draws on. exchange_third_party_invite takes the runtime mutex.
            auto const result = exchange_third_party_invite(*rt, exchange, "federation-3pid:" + origin);
            return {result.ok, result.status, result.reason};
        };

        runtime.federation.invite_handler =
            [rt](federation::InviteRequest const& invite) -> federation::InviteAcceptResult {
            // Locking: same reasoning as runtime.federation.membership_acceptor
            // above — this callback mutates store.state/events/memberships and
            // the stream-ordering/sync-stream-id counters with no lock held by
            // its direct-path caller, while the worker-relay path
            // (handle_invite_ingest_request in WorkerPool.cpp) already holds
            // rt->mutex. Take only the global recursive mutex, never a room
            // stripe mutex, so the lock order can never invert against
            // ingest_pdu_event's documented stripe-then-global ordering.
            auto guard = RuntimeLock{rt->mutex};
            auto parsed = canonicaljson::parse_lossless(invite.invite_event_json);
            if (parsed.error != canonicaljson::ParseError::none ||
                std::get_if<canonicaljson::Object>(&parsed.value.storage()) == nullptr)
            {
                return {false, 400U, "malformed invite event", {}};
            }
            // The inviting server's `unsigned` (the v1 invite carries `invite_room_state` there) is covered by
            // no signature, and the stored and returned copy must not hold it (ADR-0402). The invite's room
            // state comes from the request's own `invite_room_state` field, never from this object.
            parsed.value = events::without_unsigned(parsed.value);
            // The rules the event is redacted and signed under: the room's own
            // version where this server holds it, else the one the request
            // carries (handle_invite fills it for v1 too). Only a room with no
            // stored create takes the request's version (ADR-0179):
            // room_version_from_store would substitute "10" for it.
            auto const signing_room_version =
                stored_room_version(rt->database.persistent_store, invite.room_id)
                    .value_or(!invite.room_version.empty() ? invite.room_version : std::string{"12"});
            // Audit R06. Spec "Checks performed on receipt of a PDU", step 3:
            // "Passes hash checks, otherwise it is redacted before being
            // processed further"; "Validating hashes and signatures on received
            // events": "the receiving server should use the redacted copy it
            // calculated rather than the full copy it received". Everything
            // below (validation, authorisation, our signature, what is stored
            // and returned) uses the redacted copy. The signature was verified
            // by the caller over the redacted form, so it still holds.
            if (!events::verify_pdu_content_hash(parsed.value))
            {
                auto const* redaction_policy = rooms::find_room_version_policy(signing_room_version);
                if (redaction_policy == nullptr)
                {
                    return {false, 400U, "invite room version is not supported", {}};
                }
                auto redaction = events::redact_event(parsed.value, *redaction_policy);
                if (!redaction.error.empty())
                {
                    return {false, 400U, "content hash mismatch and invite could not be redacted", {}};
                }
                parsed.value = std::move(redaction.event);
            }
            auto const* event = std::get_if<canonicaljson::Object>(&parsed.value.storage());
            if (event == nullptr)
            {
                return {false, 400U, "malformed invite event", {}};
            }
            auto const* target_user = string_member(*event, "state_key");
            auto const* sender = string_member(*event, "sender");
            auto const* event_room_id = string_member(*event, "room_id");
            auto const* event_type = string_member(*event, "type");
            auto const* membership = content_membership(*event);
            if (target_user == nullptr || target_user->empty() || sender == nullptr || sender->empty() ||
                event_room_id == nullptr || *event_room_id != invite.room_id || event_type == nullptr ||
                *event_type != "m.room.member" || membership == nullptr || *membership != "invite")
            {
                return {false, 400U, "invite event must be an m.room.member invite", {}};
            }
            if (server_name_from_user_id(*target_user) != rt->config.server().server_name ||
                !local_user_can_be_invited(rt->database, *target_user))
            {
                return {false, 404U, "invited local user not found", {}};
            }
            // Defense-in-depth (#462): the event sender's server name must match
            // the X-Matrix-authenticated origin. handle_invite already enforces
            // this via authorize_federation_pdu, but the handler asserts it too
            // so a direct caller of invite_handler cannot bypass the check.
            if (!invite.origin.empty() && server_name_from_user_id(*sender) != invite.origin)
            {
                return {false, 400U, "invite event sender is not on the origin server", {}};
            }
            // SS7, Server-Server API PUT /v1/invite and /v2/invite: an invite for a user who blocks invites is
            // 403 M_INVITE_BLOCKED, decided here on main (the federation worker relays invites to this handler,
            // and only main holds account data) and before anything is signed or stored.
            if (invite_permission_blocks(rt->database.persistent_store, *target_user))
            {
                return {false,
                        403U,
                        matrix_error(std::string{invite_blocked_errcode}, "the invited user is not accepting invites"),
                        {}};
            }
            // Audit FED-5: a room whose current state we hold (we have its
            // create event) is authorised against that state before we sign
            // anything. This is what refuses an invite for a banned target.
            //
            // State kept after this server's last user left is not current: a federated leave
            // records only a membership row, so the held state still says the user is joined and
            // would refuse the user's own re-invite ("cannot invite already-joined user"). The room
            // counts as held only while a user of this server is joined to it, as for restricted
            // joins; a banned target is still refused by the membership row check below (ADR-0301).
            auto const room_known_locally =
                room_state_is_current(rt->database.persistent_store, invite.room_id, rt->config.server().server_name);
            if (room_known_locally)
            {
                auto const auth = authorize_invite_against_local_room(*rt, invite.room_id, invite.room_version,
                                                                      parsed.value, *sender, *target_user);
                if (!auth.allowed)
                {
                    return {false, auth.status, auth.body, {}};
                }
            }
            // Never replace a ban with an invite, whatever the room state says:
            // only an explicit unban (a leave) lifts a ban. Belt and braces for
            // rooms we do not hold state for, where the check above cannot run.
            auto const* const held_membership =
                database::find_membership_row(rt->database.persistent_store, invite.room_id, *target_user);
            if (held_membership != nullptr && held_membership->membership == "ban")
            {
                return {false, 403U, matrix_error("M_FORBIDDEN", "the invited user is banned from the room"), {}};
            }
            auto const already_joined = held_membership != nullptr && held_membership->membership == "join";
            // ADR-0964: the same request again, because its first answer was lost or came too late, is answered as the
            // first one was. Nothing is written, so no limit applies, and an invite the user has rejected stays
            // rejected.
            auto const receipt = already_joined ? RepeatedInvite::new_event
                                                : classify_repeated_invite(rt->database.persistent_store, invite,
                                                                           *sender, *target_user, held_membership);
            if (receipt == RepeatedInvite::other_event)
            {
                return {false, 400U, "the invite's event ID belongs to another event", {}};
            }
            if (receipt == RepeatedInvite::handled)
            {
                // The same ID is the same event: both callers refuse an ID that is not the hash of the event they pass
                // on. So this signs what was signed the first time.
                auto signed_again = sign_invite_event(*rt, parsed.value, signing_room_version);
                return signed_again.has_value()
                           ? federation::InviteAcceptResult{true, 200U, {}, std::move(*signed_again)}
                           : federation::InviteAcceptResult{false, 500U, "invite signing failed", {}};
            }
            // ADR-0619: past the user's stored invite limits nothing is signed. Spec (PUT /v2/invite, 403 M_FORBIDDEN):
            // "The sender is not allowed to send invites to the target user/homeserver". The check is repeated on the
            // signed record below, which is the one the writer would store. When only the bytes that all servers share
            // are used up, the largest holder's oldest invites make room (ADR-0965).
            auto const invite_limit_refusal = federation::InviteAcceptResult{
                false,
                403U,
                matrix_error("M_FORBIDDEN", "the invited user holds too many invites from other servers"),
                {}};
            auto limit_candidate = database::PersistentInvite{invite.room_id,
                                                              *target_user,
                                                              *sender,
                                                              invite.event_id,
                                                              invite.invite_event_json,
                                                              invite.invite_room_state_json,
                                                              0U};
            if (!already_joined &&
                !database::plan_remote_invite(rt->database.persistent_store, limit_candidate).has_value())
            {
                return invite_limit_refusal;
            }
            auto signed_event = sign_invite_event(*rt, parsed.value, signing_room_version);
            if (!signed_event.has_value())
            {
                return {false, 500U, "invite signing failed", {}};
            }
            // If the target user is already persistently "join" in this room, the
            // remote server's view of room state has diverged from ours. We sign the
            // invite event (to remain cooperative) but MUST NOT overwrite the local
            // "join" membership with "invite": doing so corrupts sync — the room
            // disappears from rooms.join and the user enters an infinite invite loop.
            if (already_joined)
            {
                // User is already joined: return the signed event without altering state.
                return {true, 200U, {}, std::move(*signed_event)};
            }
            limit_candidate.signed_event_json = *signed_event;
            auto const making_room = database::plan_remote_invite(rt->database.persistent_store, limit_candidate);
            if (!making_room.has_value())
            {
                return invite_limit_refusal;
            }
            // Reserve the sync position before anything commits. At its ceiling the allocator throws
            // (ADR-0315): the invite is then refused whole, and the worker waiting on this answer is
            // told so rather than timing out over an invite that was stored anyway.
            auto sync_stream_id = std::uint64_t{0U};
            try
            {
                sync_stream_id = database::allocate_sync_stream_id(rt->database.persistent_store);
            }
            catch (std::overflow_error const&)
            {
                LOG_WARNING("Invite refused: the sync stream counter is at its ceiling; event_id=" + invite.event_id);
                return {false, 500U, "sync stream counter exhausted", {}};
            }
            // They end in the transaction that stores this invite, so none ends for one that is not stored (ADR-0965).
            auto const ended_invites = remote_invites_to_end(*rt, *making_room);
            auto const stream_ordering = allocate_stream_ordering(rt->database);
            // DB-4: the membership row and the invite metadata commit together,
            // and with the invite event itself when it is stored below.
            auto projection = database::MembershipProjection{
                *target_user, "invite", stream_ordering,
                database::PersistentInvite{invite.room_id, *target_user, *sender, invite.event_id, *signed_event,
                                           invite.invite_room_state_json, stream_ordering}
            };
            // For a room whose state we hold, stop here (audit FED-5). Spec: "if the remote
            // homeserver is already in the room, it will receive the invite event twice; once
            // through this endpoint, and again through a federation transaction". The transaction
            // path does the full PDU checks and is what places the event and updates room state, and
            // storing the event here would make that later copy a duplicate that is never placed
            // (ADR-0085, ADR-0285). The membership row and invite metadata are all this endpoint
            // records; /sync shows the invite once the room's state has it (ADR-0301). An event that is stored already,
            // as history brings it, is not stored again either.
            if (room_known_locally || receipt == RepeatedInvite::known_event)
            {
                if (!database::store_membership_projection(rt->database.persistent_store, invite.room_id, projection,
                                                           ended_invites))
                {
                    return {false, 500U, "invite membership persistence failed", {}};
                }
            }
            else
            {
                // Store the invite event in the persistent event graph so it is
                // reachable during auth-chain BFS walks on subsequent send_join
                // calls for this user. Without this, make_join cannot include it
                // in auth_events and send_join cannot return it in the auth_chain.
                auto invite_pdu = database::PersistentEvent{};
                invite_pdu.event_id = invite.event_id;
                invite_pdu.room_id = invite.room_id;
                invite_pdu.sender_user_id = *sender;
                invite_pdu.json = *signed_event;
                invite_pdu.stream_ordering = stream_ordering;
                // ADR-0064 phase B1: this event carries no prev_events (it is
                // stored purely so a future send_join's auth-chain walk can
                // find it, per the comment above) and is never part of this
                // server's own timeline for the room — outlier, like
                // ingest_send_join_state's state/auth-chain events.
                invite_pdu.status = "outlier";
                auto invite_state = std::optional<database::PersistentStateEvent>{
                    database::PersistentStateEvent{invite.room_id, "m.room.member", *target_user, invite.event_id}
                };
                if (!database::store_event_with_state(rt->database.persistent_store, std::move(invite_pdu),
                                                      std::move(invite_state), std::move(projection), ended_invites))
                {
                    return {false, 500U, "invite event persistence failed", {}};
                }
            }
            log_ended_invites(ended_invites);
            if (!room_known_locally)
            {
                // R07: an appservice's virtual user is "the target of the event". No transaction will
                // bring this event again (this server is not in the room), so this is the only place
                // it can be queued; this server knows no member of the room, so only the target, the
                // sender and the room's identifiers can make an appservice interested.
                enqueue_appservice_delivery(*rt, invite.room_id, {}, invite.event_id, stream_ordering, *sender,
                                            *target_user);
            }
            if (rt->sync_notifier != nullptr)
            {
                rt->sync_notifier->publish(visible_stream_position(rt->database), sync_stream_id);
            }
            return {true, 200U, {}, std::move(*signed_event)};
        };

        runtime.federation.directory_query_provider =
            [rt](std::string_view room_alias) -> federation::FederationDirectory {
            auto const store_guard = main_store_read_lock(*rt);
            auto const found = database::find_room_alias(rt->database.persistent_store, room_alias);
            if (!found.has_value())
            {
                return {};
            }
            auto servers = std::vector<std::string>{};
            // A room's members can be of very many servers, so each is looked up in a set, not in the list. The views
            // are into the configuration and the store, which the guard keeps as they are.
            auto seen = std::unordered_set<std::string_view>{};
            auto const add = [&servers, &seen](std::string_view server) {
                if (!server.empty() && seen.insert(server).second)
                {
                    servers.emplace_back(server);
                }
            };
            add(rt->config.server().server_name);
            for (auto const& membership : rt->database.persistent_store.memberships)
            {
                if (membership.room_id == found->room_id && membership.membership == "join")
                {
                    add(server_name_from_user_id(membership.user_id));
                }
            }
            return {true, found->room_id, std::move(servers)};
        };

        runtime.federation.public_rooms_provider =
            [rt](federation::PublicRoomsRequest const& request) -> std::optional<std::string> {
            return serve_federation_public_rooms(*rt, request);
        };

        runtime.federation.backfill_provider =
            [rt](federation::BackfillRequest const& req) -> federation::BackfillResult {
            // FED-2: refuses (403) a server with no joined user in the room unless
            // the room is world readable.
            auto const store_guard = main_store_read_lock(*rt);
            return federation::build_backfill_response(rt->database.persistent_store, req,
                                                       rt->federation.config.query_policy);
        };

        runtime.federation.profile_query_provider = [rt](std::string_view user_id) -> federation::FederationProfile {
            auto const store_guard = main_store_read_lock(*rt);
            auto const profile = database::find_profile(rt->database.persistent_store, user_id);
            if (profile.has_value())
            {
                return {true, profile->displayname, profile->avatar_url, profile->fields_json};
            }
            auto const user_exists = std::ranges::any_of(rt->database.persistent_store.users,
                                                         [user_id](database::PersistentUser const& user) {
                                                             return user.user_id == user_id;
                                                         });
            return user_exists ? federation::FederationProfile{true, {}, {}} : federation::FederationProfile{};
        };

        // ADR-0831: main serves a federation request itself on some paths, and a worker's relay lands here too.
        runtime.federation.livekit_token_provider = [rt](std::string_view origin,
                                                         std::string_view body) -> federation::FederationResponse {
            auto const guard = RuntimeLock{rt->mutex};
            auto const result = issue_federation_livekit_token(*rt, origin, body);
            if (result.ok)
            {
                return {result.status, result.value};
            }
            auto const errcode =
                result.errcode.empty() ? std::string_view{"M_UNKNOWN"} : std::string_view{result.errcode};
            return {result.status, result.retry_after_ms > 0U
                                       ? matrix_error(errcode, result.reason, result.retry_after_ms)
                                       : matrix_error(errcode, result.reason)};
        };

        runtime.federation.device_keys_query_provider = [rt](std::string_view body) -> std::string {
            auto const store_guard = main_store_read_lock(*rt);
            return federation::build_device_keys_query_response(rt->database.persistent_store, body,
                                                                rt->config.server().server_name);
        };

        // A claim deletes the keys it hands out, so it holds the lock as a writer, not through main_store_read_lock.
        runtime.federation.one_time_keys_claim_provider = [rt](std::string_view body) -> std::string {
            auto const guard = RuntimeLock{rt->mutex};
            return federation::build_one_time_keys_claim_response(rt->database.persistent_store, body,
                                                                  rt->config.server().server_name);
        };

        runtime.federation.user_devices_provider = [rt](std::string_view user_id) -> std::string {
            auto const store_guard = main_store_read_lock(*rt);
            return federation::build_user_devices_response(rt->database.persistent_store, user_id);
        };

        // FED-2: every room-scoped read below takes the X-Matrix-authenticated
        // origin and answers 403 unless that server has a joined user in the room
        // (or the room is world readable). They run against whichever process's
        // store serves the request: the federation worker's room snapshot for
        // state/state_ids/backfill/get_missing_events, main's for /event.
        runtime.federation.event_query_provider = [rt](std::string_view event_id,
                                                       std::string_view origin) -> federation::RoomReadResult {
            auto const store_guard = main_store_read_lock(*rt);
            return federation::build_event_response(rt->database.persistent_store, event_id,
                                                    rt->config.server().server_name, origin);
        };

        runtime.federation.state_query_provider = [rt](std::string_view room_id, std::string_view event_id,
                                                       std::string_view origin) -> federation::RoomReadResult {
            auto const store_guard = main_store_read_lock(*rt);
            return federation::build_state_response(rt->database.persistent_store, room_id, event_id, origin);
        };

        runtime.federation.state_ids_query_provider = [rt](std::string_view room_id, std::string_view event_id,
                                                           std::string_view origin) -> federation::RoomReadResult {
            auto const store_guard = main_store_read_lock(*rt);
            return federation::build_state_ids_response(rt->database.persistent_store, room_id, event_id, origin);
        };

        runtime.federation.event_auth_query_provider = [rt](std::string_view room_id, std::string_view event_id,
                                                            std::string_view origin) -> federation::RoomReadResult {
            auto const store_guard = main_store_read_lock(*rt);
            return federation::build_event_auth_response(rt->database.persistent_store, room_id, event_id, origin);
        };

        runtime.federation.missing_events_query_provider = [rt](std::string_view room_id, std::string_view body,
                                                                std::string_view origin) -> federation::RoomReadResult {
            auto const store_guard = main_store_read_lock(*rt);
            return federation::build_get_missing_events_response(rt->database.persistent_store, room_id, body, origin,
                                                                 rt->federation.config.query_policy);
        };

        // Takes runtime.mutex itself, unlike the reads above: it seeks the room-and-time index of the store, which
        // every writer of the store changes under that mutex (ADR-0300). The work is bounded by
        // database::max_time_search_examined.
        runtime.federation.timestamp_to_event_query_provider =
            [rt](std::string_view room_id, std::int64_t ts, database::TimeDirection direction,
                 std::string_view origin) -> federation::RoomReadResult {
            auto const guard = RuntimeLock{rt->mutex};
            return federation::build_timestamp_to_event_response(rt->database.persistent_store, room_id, ts, direction,
                                                                 origin);
        };

        runtime.federation.space_hierarchy_provider = [rt](std::string_view room_id, bool suggested_only,
                                                           std::string_view origin) -> std::string {
            auto const store_guard = main_store_read_lock(*rt);
            return build_federation_space_hierarchy_response(*rt, room_id, suggested_only, origin);
        };

        // Federation media download needs the local media repository, which is
        // only available in the main process. The federation worker does not
        // carry media blobs, so this route is bypassed to main in
        // FederationRequestRouting.cpp.
        runtime.federation.media_download_provider =
            [rt](std::string_view media_id) -> media::LocalMediaDownloadResult {
            return download_local_media_for_federation(*rt, media_id);
        };
        runtime.federation.media_thumbnail_provider =
            [rt](federation::FederationThumbnailQuery const& query) -> media::LocalMediaDownloadResult {
            return download_local_media_thumbnail_for_federation(*rt, query);
        };

        // Resolve the room version from the stored m.room.create state event so
        // that authorize_federation_pdu uses the correct redaction rules when
        // verifying inbound PDU signatures.  Rooms created before v11 include
        // "origin" in the signing payload; using the wrong (later) version strips
        // it and produces a false signature failure for every inbound event.
        // A room this server holds no create event for is answered with an
        // empty string, never a guess: every caller has its own fallback for an
        // unknown room (a relayed invite takes the version the invite declares, a
        // v1 invite the spec's "1 or 2"). A "10" here once made main verify
        // invites into rooms it did not hold under v10 redaction, which keeps the
        // `origin` key v11 and later strip (Complement run 10, F1).
        runtime.federation.room_version_resolver = [rt](std::string_view room_id) -> std::string {
            auto const store_guard = main_store_read_lock(*rt);
            return stored_room_version(rt->database.persistent_store, room_id).value_or(std::string{});
        };

        // Provide room server ACL enforcement for inbound federation.  The lambda
        // inspects the current m.room.server_acl state for the room and applies
        // MSC4436 rules (deny list, allow list, allow_ip_literals) to the remote
        // server name. Ports are stripped and matching is case-insensitive.
        // ADR-0285: lets the transaction handler answer a re-sent PDU before verifying it.
        runtime.federation.pdu_already_stored = [rt](std::string_view room_id, std::string_view event_id,
                                                     std::string_view origin) -> bool {
            return pdu_event_already_stored(*rt, room_id, event_id, origin);
        };

        runtime.federation.room_server_acl_provider = [rt](std::string_view room_id,
                                                           std::string_view server_name) -> bool {
            auto const store_guard = main_store_read_lock(*rt);
            return federation::room_server_acl_allows(rt->database.persistent_store, room_id, server_name);
        };

        // ADR-0390: an admin's rule for the server that wrote an event. Read at call time because a worker sets
        // the flag after wiring: its store is no authority over rules, and main judges what it relays.
        runtime.federation.server_policy_refusal_provider = [rt](std::string_view server_name) -> std::string {
            if (rt->federation_policy_decided_upstream)
            {
                return {};
            }
            auto const decision = evaluate_inbound_federation_policy(*rt, server_name, false);
            if (decision.allowed)
            {
                return {};
            }
            return decision.reason.public_summary.empty() ? decision.reason.code : decision.reason.public_summary;
        };

        if (outbound && discovery)
        {
            // Prefer the TTL-bounded discovery cache so repeated key resolutions
            // for the same server skip the DNS cascade; fall back to the raw
            // network in test harnesses that wire only discovery_network.
            auto const key_clock = []() -> std::uint64_t {
                return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                      std::chrono::system_clock::now().time_since_epoch())
                                                      .count());
            };
            // PDU verification needs a signing key, not discovery metadata.
            // Read it directly so cached verification cannot accidentally run
            // the full resolver's discovery cascade (FED-10).
            // A federation worker's key mirror starts empty and holds only what main sent it (ADR-0733), so a
            // miss asks main for that one server's public rows before the lookup gives up: a key main already
            // verified needs no discovery and no fetch here, as when the worker loaded main's table at start.
            runtime.federation.cached_pdu_key_lookup =
                [&store = runtime.database.persistent_store, own_name = runtime.config.server().server_name, key_clock,
                 read_through = runtime.database.remote_signing_keys_read_through](
                    std::string_view server_name,
                    std::string_view key_id) -> std::optional<federation::FederationKeyRecord> {
                if (server_name == own_name)
                {
                    return federation::find_own_server_signing_key(store, server_name, key_id);
                }
                auto key = federation::find_cached_remote_key(store, server_name, key_id);
                if (key.has_value() && federation::cached_remote_key_usable(*key, key_clock()))
                {
                    return key;
                }
                if (read_through && database::refresh_remote_signing_keys(store, server_name))
                {
                    key = federation::find_cached_remote_key(store, server_name, key_id);
                    if (key.has_value() && federation::cached_remote_key_usable(*key, key_clock()))
                    {
                        return key;
                    }
                }
                return std::nullopt;
            };

            // A key-only cache hit says nothing about discovery. Production
            // resolves known-peer key rotation directly from the cache above;
            // every discovery-capable resolver call must still be admitted.
            runtime.federation.remote_key_cache_probe = {};
            // A worker's key mirror is a start-up snapshot, so its resolver reads
            // the database for a key main cached since before it fetches one.
            auto const mirror_refresh = runtime.database.remote_signing_keys_read_through
                                            ? federation::KeyMirrorRefresh::on_miss
                                            : federation::KeyMirrorRefresh::never;
            if (cached != nullptr)
            {
                runtime.federation.remote_key_resolver = federation::make_persistent_remote_key_resolver(
                    runtime.database.persistent_store, *outbound, *cached, timeout, key_clock,
                    runtime.config.server().server_name, mirror_refresh);
            }
            else
            {
                runtime.federation.remote_key_resolver = federation::make_persistent_remote_key_resolver(
                    runtime.database.persistent_store, *outbound, *discovery, timeout, key_clock,
                    runtime.config.server().server_name, mirror_refresh);
            }
            // ADR-0391: a key fetch is outbound traffic like any other, so a server the operator excludes is not
            // asked for one on any path. Only the config is read here: this runs on key-resolution tasks, which
            // must not wait for runtime.mutex (ADR-0390 judges the admin's rules before they start).
            runtime.federation.remote_key_resolver =
                [policy = runtime.federation.config, resolver = std::move(runtime.federation.remote_key_resolver)](
                    std::string_view server_name,
                    std::string_view key_id) -> std::optional<federation::FederationRemoteRuntime> {
                if (!federation::federation_server_policy(policy, server_name).allowed)
                {
                    return std::nullopt;
                }
                return resolver(server_name, key_id);
            };
            auto key = ensure_runtime_server_signing_key(runtime);
            auto constexpr expected_secret_bytes = crypto::ed25519_secret_key_bytes;
            if (!key.has_value() || runtime.database.signing_secret_key.bytes().size() != expected_secret_bytes)
            {
                log_diagnostic("dispatch.start.rejected", {
                                                              {"reason", "server signing key unavailable", false}
                });
                return;
            }
            auto dispatch_config = federation::DispatchWorkerConfig{};
            dispatch_config.origin = runtime.config.server().server_name;
            dispatch_config.max_queue_depth = runtime.federation.config.outbound_queue_capacity;
            dispatch_config.max_retries = runtime.federation.config.outbound_max_retries;
            dispatch_config.delivery_threads = runtime.federation.config.outbound_delivery_threads;
            dispatch_config.key_id = key->key_id;
            dispatch_config.destination_refusal = [policy = runtime.federation.config](std::string_view destination) {
                return federation::federation_server_policy(policy, destination).reason;
            };
            // Move the signing key into the worker's own mlocked, zeroised
            // SecretBuffer rather than an unpinned std::string. The runtime
            // retains its own SecretBuffer; both are wiped independently.
            dispatch_config.secret_key = core::SecretBuffer{runtime.database.signing_secret_key.bytes()};
            auto const discovery_timeout =
                std::min(timeout > 0U ? timeout : 30U, federation::dispatch_discovery_timeout_seconds);
            // A remembered discovery failure is never served to the dispatch worker (ADR-0749).
            auto resolver = federation::make_dispatch_resolver(discovery, cached, discovery_timeout);
            auto clock = []() -> std::uint64_t {
                return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                      std::chrono::system_clock::now().time_since_epoch())
                                                      .count());
            };
            auto sleep_fn = [](std::chrono::milliseconds ms) {
                std::this_thread::sleep_for(ms);
            };
            if (!runtime.dispatch_worker)
            {
                runtime.dispatch_worker = std::make_unique<federation::DispatchWorker>(
                    std::move(dispatch_config), *outbound, std::move(resolver), std::move(clock), std::move(sleep_fn),
                    &runtime.database.persistent_store);
                std::ignore = runtime.dispatch_worker->replay_pending();
                try
                {
                    runtime.dispatch_worker->start();
                }
                catch (std::system_error const& e)
                {
                    // Thread creation failed (e.g. TasksMax exhausted, RLIMIT_NPROC).
                    // Destroy the worker so the next call re-attempts construction
                    // rather than using a worker stuck in a not-started state.
                    log_diagnostic("dispatch.start.failed",
                                   {
                                       {"reason", e.what(),                         false},
                                       {"code",   std::to_string(e.code().value()), false}
                    });
                    runtime.dispatch_worker.reset();
                    // Do not propagate — let the caller's operation fail cleanly
                    // with a federation-unavailable error rather than an uncaught
                    // exception that kills the thread pool worker.
                    return;
                }
            }
            // No refresh branch here: this function returns early once the federation
            // callbacks exist, so a second call after a rotation never reaches this
            // point. rotate_server_signing_key hands the worker its new identity
            // directly instead.
        }
    }

} // namespace

namespace
{

    // An event this server cannot verify, as far as a list of state needs to know it.
    struct UnverifiableEvent final
    {
        // The server of its sender, whose signature does not verify here.
        std::string server_name{};
        std::string event_type{};
        // nullopt when it is no state event.
        std::optional<std::string> state_key{};
    };

    // The failed retries of a PDU after which a key that has not come yet is no longer waited for (ADR-0956). Until
    // then the PDU has waited for 30 s, 30 s, 60 s and 120 s, and the longest lookup from the RecoveryKeyQueue takes
    // 130 s.
    constexpr auto max_attempts_awaiting_key = std::uint32_t{3U};

    // Configured per-PDU limits bound backfill call fan-out and snapshot size.
    // The separate per-PDU snapshot-call cap limits snapshot fan-out; all these
    // calls also consume BackfillBudget's shared total-call and wall-clock caps.
    struct BackfillBudget final
    {
        std::size_t calls{};
        std::size_t max_calls{};
        std::chrono::steady_clock::time_point deadline{};
        bool key_resolution_locally_denied{};
        // ADR-0760: state events a /state_ids snapshot listed that the origin, asked with GET /event during this
        // recovery, did not supply (refused, missing, unusable or no answer). A later snapshot in the same recovery
        // that lists one of them cannot be completed, so it ends without asking again. Only listed state events are
        // recorded: the per-reference fetch and a snapshot's own target are asked for separately, as before. Never
        // outlives the recovery; the next deferred retry asks again.
        std::unordered_set<std::string> unsupplied_events{};
        // ADR-0956: the events of this recovery whose signature does not verify with any key this server can get, and
        // those that name one of them in their auth_events. Asking again in the same recovery gives nothing else.
        // NOLINTNEXTLINE(misc-non-private-member-variables-in-classes): as the other members.
        std::unordered_map<std::string, UnverifiableEvent> unverifiable_events{};
        // Whether an event is not called unverifiable yet while the keys of its server are still looked up.
        // NOLINTNEXTLINE(misc-non-private-member-variables-in-classes): as the other members.
        bool awaits_late_keys{true};

        [[nodiscard]] auto is_unverifiable(std::string const& event_id) const -> bool
        {
            return unverifiable_events.contains(event_id);
        }

        // Whether a list of state from `origin` can be used without the event: it is unverifiable, and it is no event
        // of `origin` itself, which would then list what it forged.
        [[nodiscard]] auto may_leave_out(std::string const& event_id, std::string_view origin) const -> bool
        {
            auto const found = unverifiable_events.find(event_id);
            return found != unverifiable_events.end() && found->second.server_name != origin;
        }

        [[nodiscard]] auto origin_did_not_supply(std::string_view event_id) const -> bool
        {
            return unsupplied_events.contains(std::string{event_id});
        }

        [[nodiscard]] auto within_deadline() const noexcept -> bool
        {
            return std::chrono::steady_clock::now() < deadline;
        }

        [[nodiscard]] auto can_begin_call() const noexcept -> bool
        {
            return !key_resolution_locally_denied && calls < max_calls && within_deadline();
        }

        [[nodiscard]] auto begin_call() noexcept -> bool
        {
            if (!can_begin_call())
            {
                return false;
            }
            ++calls;
            return true;
        }

        [[nodiscard]] auto timeout_seconds(std::uint32_t remote_timeout_seconds) const noexcept -> std::uint32_t
        {
            auto const remaining = deadline - std::chrono::steady_clock::now();
            if (remaining <= std::chrono::steady_clock::duration::zero())
            {
                return 0U;
            }
            auto const rounded = std::chrono::ceil<std::chrono::seconds>(remaining).count();
            auto const ceiling = static_cast<std::uint32_t>(std::max<std::int64_t>(1, rounded));
            return remote_timeout_seconds == 0U ? ceiling : std::min(remote_timeout_seconds, ceiling);
        }
    };

    struct BackfillResult final
    {
        bool stored_any{};
        bool locally_denied{};
        // The state before the received PDU as its server listed it, asked for when a prev_event of the PDU is one this
        // server cannot verify, so that the state after it can never be known here (ADR-0956).
        std::optional<std::vector<database::PersistentStateGroupStateEntry>> listed_state_before{};
    };

    // A PDU that was fetched during one recovery and could not be placed yet
    // because the history before it is missing. It is kept for the rest of that
    // recovery so that it is neither fetched twice nor lost: it names the
    // prev_event the state snapshot must be asked about, and it is placed once
    // that snapshot is in. Nothing here has been stored; every entry is verified
    // from scratch when it is placed. Never outlives one
    // backfill_missing_pdu_references call.
    struct HeldPdu final
    {
        std::string json{};
        federation::InboundPduEnvelope envelope{};
    };
    using HeldPdus = std::unordered_map<std::string, HeldPdu>;

    // Returns true when the store has an event with this event_id and it has a
    // recorded after-state group (so it can serve as a prev_event for state-
    // before computation). Outliers and pre-ADR-0064 events may exist but have
    // no state group.
    [[nodiscard]] auto event_has_state_group(database::PersistentStore const& store, std::string_view event_id) -> bool
    {
        return database::find_event_state_group(store, event_id).has_value();
    }

    // Returns true when every prev_event of the parsed event has a recorded
    // state group. Used by the /state_ids fallback to decide whether a
    // verification failure is due to a missing state-before (ADR-0069 option A)
    // or some other reason.
    [[nodiscard]] auto prev_events_have_state_groups(database::PersistentStore const& store,
                                                     rooms::RoomVersionPolicy const& policy,
                                                     std::string_view event_json) -> bool
    {
        auto const envelope_opt = federation::parse_inbound_pdu_envelope(std::string{event_json}, policy.id);
        if (!envelope_opt.has_value())
        {
            return false;
        }
        for (auto const& id : envelope_opt->prev_event_ids)
        {
            if (!event_has_state_group(store, id))
            {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] auto array_member(canonicaljson::Object const& object, std::string_view key) noexcept
        -> canonicaljson::Array const*
    {
        auto const* value = object_member(object, key);
        return value == nullptr ? nullptr : std::get_if<canonicaljson::Array>(&value->storage());
    }

    // Returns the IDs of auth_events the store cannot resolve at all, and the
    // IDs of prev_events that are either absent or have no recorded state group.
    // database::find_missing_event_references is the one definition: retained PDUs are
    // indexed by the same IDs (ADR-0326).
    [[nodiscard]] auto collect_missing_pdu_references(database::PersistentStore const& store,
                                                      federation::InboundPduEnvelope const& envelope)
        -> std::pair<std::vector<std::string>, std::vector<std::string>>
    {
        auto missing = database::find_missing_event_references(store, envelope.auth_event_ids, envelope.prev_event_ids);
        return {std::move(missing.auth), std::move(missing.prev)};
    }

    [[nodiscard]] auto signing_material_for_backfill(HomeserverRuntime& runtime)
        -> std::pair<std::string, core::SecretBuffer>
    {
        auto const signing_key = find_active_server_signing_key(runtime);
        if (!signing_key.has_value())
        {
            return {};
        }
        return {signing_key->key_id, core::SecretBuffer{runtime.database.signing_secret_key.bytes()}};
    }

    // Fetch a list of event JSON bodies from the origin via
    // POST /_matrix/federation/v1/get_missing_events/{roomId}. Returns the parsed
    // "events" array on success. Must be called with runtime.mutex released.
    [[nodiscard]] auto fetch_get_missing_events(HomeserverRuntime& runtime, std::string_view room_id,
                                                std::string_view origin, std::vector<std::string> const& latest_events,
                                                std::vector<std::string> const& earliest_events, std::size_t limit,
                                                BackfillBudget& budget) -> std::optional<std::vector<std::string>>
    {
        auto [key_id, secret_key] = signing_material_for_backfill(runtime);
        if (secret_key.bytes().empty())
        {
            LOG_WARNING("Backfill signing key unavailable; cannot fetch missing events");
            return std::nullopt;
        }

        auto request_body = canonicaljson::Object{};
        auto latest = canonicaljson::Array{};
        for (auto const& id : latest_events)
        {
            latest.push_back(canonicaljson::Value{id});
        }
        auto earliest = canonicaljson::Array{};
        for (auto const& id : earliest_events)
        {
            earliest.push_back(canonicaljson::Value{id});
        }
        request_body.push_back(canonicaljson::make_member("latest_events", canonicaljson::Value{std::move(latest)}));
        request_body.push_back(
            canonicaljson::make_member("earliest_events", canonicaljson::Value{std::move(earliest)}));
        request_body.push_back(
            canonicaljson::make_member("limit", canonicaljson::Value{static_cast<std::int64_t>(limit)}));
        request_body.push_back(canonicaljson::make_member("min_depth", canonicaljson::Value{std::int64_t{0}}));
        auto const serialized = canonicaljson::serialize_canonical(canonicaljson::Value{std::move(request_body)});
        if (serialized.error != canonicaljson::CanonicalJsonError::none)
        {
            return std::nullopt;
        }

        auto tx = federation::make_outbound_transaction(std::string{origin}, "POST",
                                                        "/_matrix/federation/v1/get_missing_events/" +
                                                            core::percent_encode_path_component(room_id),
                                                        runtime.config.server().server_name, serialized.output);
        if (!budget.begin_call())
        {
            return std::nullopt;
        }
        auto const timeout = budget.timeout_seconds(runtime.federation.config.remote_timeout_seconds);
        if (timeout == 0U)
        {
            return std::nullopt;
        }
        // Signature-verified: each PDU is verified one by one before it is stored.
        auto const [ok, body] =
            perform_sync_outbound_call(runtime, OutboundAnswerTrust::signature_verified, room_id, tx, key_id,
                                       std::move(secret_key), "federation.backfill.get_missing_events_failed", timeout,
                                       static_cast<std::size_t>(runtime.federation.config.backfill_response_max_bytes));
        if (!ok)
        {
            return std::nullopt;
        }

        auto const parsed = canonicaljson::parse_json(body);
        if (parsed.error != canonicaljson::ParseError::none)
        {
            return std::nullopt;
        }
        auto const* root = std::get_if<canonicaljson::Object>(&parsed.value.storage());
        if (root == nullptr)
        {
            return std::nullopt;
        }
        auto const* events = array_member(*root, "events");
        if (events == nullptr)
        {
            return std::nullopt;
        }

        auto result = std::vector<std::string>{};
        result.reserve(events->size());
        for (auto const& entry : *events)
        {
            auto const serialized_entry = canonicaljson::serialize_canonical(entry);
            if (serialized_entry.error == canonicaljson::CanonicalJsonError::none)
            {
                result.push_back(serialized_entry.output);
            }
        }
        return result;
    }

    // Spec: GET /_matrix/federation/v1/event/{eventId} returns a Transaction
    // object whose "pdus" array contains the requested PDU. Extract and return
    // the first PDU as canonical JSON; fall back to the body, also as canonical
    // JSON, when it already looks like a single PDU.
    [[nodiscard]] auto extract_pdu_from_event_response(std::string_view body) -> std::optional<std::string>
    {
        if (body.empty() || body.front() != '{')
        {
            return std::nullopt;
        }
        auto const parsed = canonicaljson::parse_json(body);
        if (parsed.error != canonicaljson::ParseError::none)
        {
            return std::nullopt;
        }
        auto const* root = std::get_if<canonicaljson::Object>(&parsed.value.storage());
        if (root == nullptr)
        {
            return std::nullopt;
        }
        auto const* pdus = array_member(*root, "pdus");
        if (pdus != nullptr && !pdus->empty())
        {
            auto const serialized = canonicaljson::serialize_canonical(pdus->front());
            if (serialized.error == canonicaljson::CanonicalJsonError::none)
            {
                return serialized.output;
            }
            return std::nullopt;
        }
        // No Transaction wrapper: the body is the PDU. It is re-serialised as the `pdus` branch does, so that what is
        // stored is canonical bytes and a key spelt with an escape is spelt literally (C43, ADR-0710).
        if (std::holds_alternative<canonicaljson::Object>(parsed.value.storage()))
        {
            auto const serialized = canonicaljson::serialize_canonical(parsed.value);
            if (serialized.error == canonicaljson::CanonicalJsonError::none)
            {
                return serialized.output;
            }
        }
        return std::nullopt;
    }

    // The PDU a GET /_matrix/federation/v1/event/{eventId} response carries,
    // provided it is the event that was asked for: its ID, computed under the
    // room's version, must equal `requested_event_id`. Anything else is the
    // origin answering a question nobody asked and is dropped rather than
    // stored.
    [[nodiscard]] auto requested_pdu_from_event_response(std::string_view body, std::string_view requested_event_id,
                                                         rooms::RoomVersionPolicy const& policy)
        -> std::optional<std::string>
    {
        auto json = extract_pdu_from_event_response(body);
        if (!json.has_value())
        {
            return std::nullopt;
        }
        auto const parsed = canonicaljson::parse_lossless(*json);
        if (parsed.error != canonicaljson::ParseError::none)
        {
            return std::nullopt;
        }
        auto const id = events::make_reference_hash_event_id(parsed.value, policy);
        if (!id.error.empty() || id.event_id != requested_event_id)
        {
            LOG_WARNING("Backfill dropped an /event response that is not the requested event: requested=" +
                        std::string{requested_event_id} + " returned=" + id.event_id);
            return std::nullopt;
        }
        return json;
    }

    // Spec: GET /_matrix/federation/v1/event_auth/{roomId}/{eventId} returns an
    // object with an "auth_chain" array of PDUs. Extract each PDU as canonical
    // JSON and return them in order; reject malformed responses.
    [[nodiscard]] auto extract_pdus_from_auth_chain_response(std::string_view body)
        -> std::optional<std::vector<std::string>>
    {
        if (body.empty() || body.front() != '{')
        {
            return std::nullopt;
        }
        auto const parsed = canonicaljson::parse_json(body);
        if (parsed.error != canonicaljson::ParseError::none)
        {
            return std::nullopt;
        }
        auto const* root = std::get_if<canonicaljson::Object>(&parsed.value.storage());
        if (root == nullptr)
        {
            return std::nullopt;
        }
        auto const* auth_chain = array_member(*root, "auth_chain");
        if (auth_chain == nullptr)
        {
            return std::nullopt;
        }
        auto result = std::vector<std::string>{};
        result.reserve(auth_chain->size());
        for (auto const& pdu : *auth_chain)
        {
            auto const serialized = canonicaljson::serialize_canonical(pdu);
            if (serialized.error != canonicaljson::CanonicalJsonError::none)
            {
                return std::nullopt;
            }
            result.push_back(std::move(serialized.output));
        }
        return result;
    }

    [[nodiscard]] auto fetch_event_by_id(HomeserverRuntime& runtime, std::string_view room_id, std::string_view origin,
                                         std::string_view event_id, rooms::RoomVersionPolicy const& policy,
                                         std::size_t& outbound_calls, BackfillBudget& budget)
        -> std::optional<std::string>
    {
        if (outbound_calls >= runtime.federation.config.backfill.max_outbound_calls || !budget.can_begin_call())
        {
            return std::nullopt;
        }
        auto [key_id, secret_key] = signing_material_for_backfill(runtime);
        if (secret_key.bytes().empty())
        {
            return std::nullopt;
        }
        auto tx = federation::make_outbound_transaction(
            std::string{origin}, "GET", "/_matrix/federation/v1/event/" + core::percent_encode_path_component(event_id),
            runtime.config.server().server_name, "");
        if (!budget.begin_call())
        {
            return std::nullopt;
        }
        ++outbound_calls;
        auto const timeout = budget.timeout_seconds(runtime.federation.config.remote_timeout_seconds);
        if (timeout == 0U)
        {
            return std::nullopt;
        }
        // Signature-verified: the PDU is verified before it is stored.
        auto const [ok, body] =
            perform_sync_outbound_call(runtime, OutboundAnswerTrust::signature_verified, room_id, tx, key_id,
                                       std::move(secret_key), "federation.backfill.event_fetch_failed", timeout,
                                       static_cast<std::size_t>(runtime.federation.config.backfill_response_max_bytes));
        if (!ok)
        {
            return std::nullopt;
        }
        return requested_pdu_from_event_response(body, event_id, policy);
    }

    // Snapshot-phase variant of fetch_event_by_id. Uses the separate snapshot
    // budget (ADR-0069 option A) instead of the general PDU backfill budget.
    [[nodiscard]] auto fetch_snapshot_event_by_id(HomeserverRuntime& runtime, std::string_view room_id,
                                                  std::string_view origin, std::string_view event_id,
                                                  rooms::RoomVersionPolicy const& policy, std::size_t& snapshot_calls,
                                                  BackfillBudget& budget) -> std::optional<std::string>
    {
        if (snapshot_calls >= runtime.federation.config.backfill.max_snapshot_outbound_calls ||
            !budget.can_begin_call())
        {
            return std::nullopt;
        }
        auto [key_id, secret_key] = signing_material_for_backfill(runtime);
        if (secret_key.bytes().empty())
        {
            return std::nullopt;
        }
        auto tx = federation::make_outbound_transaction(
            std::string{origin}, "GET", "/_matrix/federation/v1/event/" + core::percent_encode_path_component(event_id),
            runtime.config.server().server_name, "");
        if (!budget.begin_call())
        {
            return std::nullopt;
        }
        ++snapshot_calls;
        auto const timeout = budget.timeout_seconds(runtime.federation.config.remote_timeout_seconds);
        if (timeout == 0U)
        {
            return std::nullopt;
        }
        // Signature-verified: the PDU is verified before it is stored.
        auto const [ok, body] = perform_sync_outbound_call(
            runtime, OutboundAnswerTrust::signature_verified, room_id, tx, key_id, std::move(secret_key),
            "federation.backfill.snapshot_event_fetch_failed", timeout,
            static_cast<std::size_t>(runtime.federation.config.backfill_response_max_bytes));
        if (!ok)
        {
            return std::nullopt;
        }
        return requested_pdu_from_event_response(body, event_id, policy);
    }

    // Parses a JSON object response and returns the string array under `key`,
    // or nullopt when the key is missing or not an array of strings. Used for
    // /state_ids and /event_auth responses.
    [[nodiscard]] auto string_array_member(canonicaljson::Object const& object, std::string_view key) noexcept
        -> std::optional<std::vector<std::string>>
    {
        auto const* value = object_member(object, key);
        if (value == nullptr)
        {
            return std::nullopt;
        }
        auto const* array = std::get_if<canonicaljson::Array>(&value->storage());
        if (array == nullptr)
        {
            return std::nullopt;
        }
        auto result = std::vector<std::string>{};
        result.reserve(array->size());
        for (auto const& entry : *array)
        {
            auto const* str = std::get_if<std::string>(&entry.storage());
            if (str == nullptr)
            {
                return std::nullopt;
            }
            result.push_back(*str);
        }
        return result;
    }

    // Spec: GET /_matrix/federation/v1/state_ids/{roomId}?event_id=...
    // Returns the "pdu_ids" and "auth_chain_ids" arrays on success.
    [[nodiscard]] auto fetch_state_ids(HomeserverRuntime& runtime, std::string_view room_id, std::string_view origin,
                                       std::string_view event_id, std::size_t& outbound_calls, BackfillBudget& budget)
        -> std::optional<std::pair<std::vector<std::string>, std::vector<std::string>>>
    {
        if (outbound_calls >= runtime.federation.config.backfill.max_outbound_calls || !budget.can_begin_call())
        {
            return std::nullopt;
        }
        auto [key_id, secret_key] = signing_material_for_backfill(runtime);
        if (secret_key.bytes().empty())
        {
            return std::nullopt;
        }
        auto const path = std::string{"/_matrix/federation/v1/state_ids/"} +
                          core::percent_encode_path_component(room_id) +
                          "?event_id=" + core::percent_encode_path_component(event_id);
        auto tx = federation::make_outbound_transaction(std::string{origin}, "GET", path,
                                                        runtime.config.server().server_name, "");
        if (!budget.begin_call())
        {
            return std::nullopt;
        }
        ++outbound_calls;
        auto const timeout = budget.timeout_seconds(runtime.federation.config.remote_timeout_seconds);
        if (timeout == 0U)
        {
            return std::nullopt;
        }
        // Unverified: the event IDs name the state a later event is judged against, and nothing signs
        // the choice of which IDs; the PDUs they lead to are verified, the list is not.
        auto const [ok, body] =
            perform_sync_outbound_call(runtime, OutboundAnswerTrust::unverified, room_id, tx, key_id,
                                       std::move(secret_key), "federation.backfill.state_ids_failed", timeout,
                                       static_cast<std::size_t>(runtime.federation.config.backfill_response_max_bytes));
        if (!ok)
        {
            return std::nullopt;
        }

        auto const parsed = canonicaljson::parse_json(body);
        if (parsed.error != canonicaljson::ParseError::none)
        {
            return std::nullopt;
        }
        auto const* root = std::get_if<canonicaljson::Object>(&parsed.value.storage());
        if (root == nullptr)
        {
            return std::nullopt;
        }
        auto const pdu_ids = string_array_member(*root, "pdu_ids");
        auto const auth_chain_ids = string_array_member(*root, "auth_chain_ids");
        if (!pdu_ids.has_value() || !auth_chain_ids.has_value())
        {
            return std::nullopt;
        }
        return std::make_pair(std::move(*pdu_ids), std::move(*auth_chain_ids));
    }

    // True when `json` is a PDU this server may even consider: within the 65 536 byte event limit,
    // canonical JSON (no floats, integers in range) and with a valid envelope (identifier and type
    // lengths, a `state_key` of at most 255 bytes). Spec: Client-Server "Size limits" and the
    // Appendices' Canonical JSON.
    [[nodiscard]] auto returned_pdu_is_well_formed(std::string_view json, rooms::RoomVersionPolicy const& policy)
        -> bool
    {
        if (json.size() > events::max_event_size_bytes)
        {
            return false;
        }
        auto const parsed = canonicaljson::parse_lossless(json);
        return parsed.error == canonicaljson::ParseError::none &&
               events::parse_event_envelope(parsed.value).error.empty() &&
               federation::pdu_format_violation(parsed.value, policy).empty();
    }

    // Spec: GET /_matrix/federation/v1/event_auth/{roomId}/{eventId} returns the
    // full auth chain for an event as an array of PDUs. This is used by the
    // /state_ids fallback to verify historical state events whose prev_events
    // have no recorded state groups (ADR-0069 option A).
    [[nodiscard]] auto fetch_event_auth(HomeserverRuntime& runtime, std::string_view room_id, std::string_view origin,
                                        std::string_view event_id, std::size_t& snapshot_calls, BackfillBudget& budget)
        -> std::optional<std::vector<std::string>>
    {
        if (snapshot_calls >= runtime.federation.config.backfill.max_snapshot_outbound_calls ||
            !budget.can_begin_call())
        {
            return std::nullopt;
        }
        auto [key_id, secret_key] = signing_material_for_backfill(runtime);
        if (secret_key.bytes().empty())
        {
            return std::nullopt;
        }
        auto const path = std::string{"/_matrix/federation/v1/event_auth/"} +
                          core::percent_encode_path_component(room_id) + "/" +
                          core::percent_encode_path_component(event_id);
        auto tx = federation::make_outbound_transaction(std::string{origin}, "GET", path,
                                                        runtime.config.server().server_name, "");
        if (!budget.begin_call())
        {
            return std::nullopt;
        }
        ++snapshot_calls;
        auto const timeout = budget.timeout_seconds(runtime.federation.config.remote_timeout_seconds);
        if (timeout == 0U)
        {
            return std::nullopt;
        }
        // Signature-verified: every PDU of the chain is verified before it is stored.
        auto const [ok, body] =
            perform_sync_outbound_call(runtime, OutboundAnswerTrust::signature_verified, room_id, tx, key_id,
                                       std::move(secret_key), "federation.backfill.event_auth_failed", timeout,
                                       static_cast<std::size_t>(runtime.federation.config.backfill_response_max_bytes));
        if (!ok)
        {
            return std::nullopt;
        }
        return extract_pdus_from_auth_chain_response(body);
    }

    [[nodiscard]] auto sender_domain_from_user_id(std::string_view user_id) noexcept -> std::string_view
    {
        auto const at = user_id.find('@');
        auto const start = at == std::string_view::npos ? std::size_t{0U} : at + 1U;
        auto const colon = user_id.find(':', start);
        if (colon == std::string_view::npos)
        {
            return {};
        }
        return user_id.substr(colon + 1U);
    }

    // Whether a failed signature check says nothing about the event: a key lookup was refused here (503) or there was
    // no time left for it (504).
    [[nodiscard]] auto key_status_is_unknown(federation::FederationDecision const& decision) noexcept -> bool
    {
        return decision.status == 503U || decision.status == 504U;
    }

    // Verifies and stores a single backfilled event as an outlier. The event's
    // prev_events MUST already have recorded state groups unless the state the
    // origin listed for it is supplied in `listed_state_before`; otherwise it is
    // dropped. The list is used only where the state cannot be computed here.
    // Returns true when the event was stored (or was already present), false when
    // it failed verification.
    // NOLINTBEGIN(bugprone-easily-swappable-parameters): a room ID, a server name and a document.
    [[nodiscard]] auto verify_and_store_backfilled_event(
        HomeserverRuntime& runtime, std::string_view room_id, std::string_view origin, std::string_view event_json,
        rooms::RoomVersionPolicy const& policy, BackfillBudget& budget,
        std::optional<std::vector<database::PersistentStateGroupStateEntry>> const& listed_state_before = std::nullopt,
        bool allow_auth_events_only = false) -> bool
    // NOLINTEND(bugprone-easily-swappable-parameters)
    {
        if (budget.key_resolution_locally_denied || event_json.empty() || event_json.front() != '{')
        {
            return false;
        }
        auto const version_resolver = [&policy](std::string_view) {
            return std::string{policy.id};
        };
        auto const pdu = federation::parse_federation_pdu(event_json, version_resolver);
        if (pdu.event_id.empty() || pdu.room_id != room_id)
        {
            return false;
        }

        if (budget.is_unverifiable(pdu.event_id))
        {
            return false;
        }

        auto const parsed = canonicaljson::parse_lossless(event_json);
        if (parsed.error != canonicaljson::ParseError::none)
        {
            return false;
        }
        // Not while the keys of `server_name`, which should verify it, are looked up outside the recovery: a slow
        // server's event is not lost for that. A PDU waits so only for a time (max_attempts_awaiting_key), or a server
        // that is always slow for one key would still hold up the room.
        auto const cannot_be_verified = [&](std::string_view server_name) {
            if (budget.awaits_late_keys && federation::RecoveryKeyQueue::process().holds(server_name))
            {
                return;
            }
            auto const* object = std::get_if<canonicaljson::Object>(&parsed.value.storage());
            auto const* state_key = object == nullptr ? nullptr : string_member(*object, "state_key");
            budget.unverifiable_events.insert_or_assign(
                pdu.event_id,
                UnverifiableEvent{std::string{sender_domain_from_user_id(pdu.sender)}, pdu.event_type,
                                  state_key == nullptr ? std::nullopt : std::optional<std::string>{*state_key}});
        };

        // ADR-0069 option A: an event this server already stores need not be
        // verified again. This lets locally-created genesis events returned in
        // an /event_auth auth chain through, though they carry this server's
        // signature rather than a remote one; such rows are found by the JSON's
        // "event_id" field (fixtures and older rows use textual IDs). The field
        // is the origin's to write and proves nothing on its own, so the stored
        // event must also be the very same event: its reference hash, which
        // binds the full content through the content hash, must equal this
        // one's (0.12.13). Events without the field (every v3+ PDU) are not
        // short-circuited here: a stored outlier must still reach the promotion
        // below when a snapshot supplies its state (ADR-0070).
        auto const supplied_hash = events::make_reference_hash(parsed.value, policy);
        if (supplied_hash.error.empty())
        {
            auto const* raw_obj = std::get_if<canonicaljson::Object>(&parsed.value.storage());
            auto const* raw_event_id = raw_obj == nullptr ? nullptr : string_member(*raw_obj, "event_id");
            auto const stripe = std::hash<std::string>{}(std::string{room_id}) % room_mutex_stripe_count;
            auto stripe_guard = std::unique_lock{runtime.room_stripe_mutexes[stripe]};
            auto global_guard = RuntimeLock{runtime.mutex};
            // C30: one indexed lookup by the event_id member, not a walk of every row of the event table under
            // the global lock. Only a v1/v2 PDU carries the member; a v3+ PDU that does is refused where it enters.
            if (raw_event_id != nullptr)
            {
                auto const stored_row = runtime.database.persistent_store.events.find(*raw_event_id);
                if (stored_row != runtime.database.persistent_store.events.end())
                {
                    auto const stored = canonicaljson::parse_lossless(stored_row->json);
                    if (stored.error == canonicaljson::ParseError::none)
                    {
                        auto const stored_hash = events::make_reference_hash(stored.value, policy);
                        if (stored_hash.error.empty() && stored_hash.sha256 == supplied_hash.sha256)
                        {
                            return true;
                        }
                    }
                }
            }
        }

        // ADR-0390: the operator's policy holds for the server that wrote the event, whichever peer served it, and
        // before any of its keys is looked up. An event we already hold has been answered above.
        if (auto const refusal =
                federation::operator_policy_refusal(runtime.federation, sender_domain_from_user_id(pdu.sender));
            !refusal.empty())
        {
            log_diagnostic(
                "backfill.policy_rejected",
                {
                    {"event_id", pdu.event_id, false},
                    {"room_id",  pdu.room_id,  false},
                    {"reason",   refusal,      false}
            });
            return false;
        }

        auto effective_pdu = parsed.value;
        // What the origin put in `unsigned` is covered by no signature or hash, so it is never stored (ADR-0402).
        auto stripped_json = events::without_unsigned_json(event_json);
        if (!stripped_json.has_value())
        {
            return false;
        }
        auto stored_json = std::move(*stripped_json);
        if (!events::verify_pdu_content_hash(effective_pdu))
        {
            auto const redaction = events::redact_event(effective_pdu, policy);
            if (!redaction.error.empty())
            {
                return false;
            }
            effective_pdu = std::move(redaction.event);
            auto const serialized = canonicaljson::serialize_canonical(effective_pdu);
            if (serialized.error != canonicaljson::CanonicalJsonError::none)
            {
                return false;
            }
            stored_json = serialized.output;
        }

        auto const sender_domain = sender_domain_from_user_id(pdu.sender);
        if (sender_domain.empty())
        {
            return false;
        }
        // The lookups count for the server that was asked for the event (ADR-0949, ADR-0966).
        // R05 (ADR-0183): every key ID the event lists for its sender's server
        // is a candidate (at most max_signature_keys_per_server), each an
        // admitted lookup, none started after the backfill deadline. The
        // overload flag follows the decision (503: a candidate was locally
        // denied and none verified), not whichever lookup ran last.
        auto const signature_decision = federation::authorize_federation_pdu_sender(
            pdu, std::nullopt,
            [&runtime, origin](std::string_view server_name, std::string_view key_id) {
                return federation::resolve_verification_key_caused_by(runtime.federation, origin, server_name, key_id);
            },
            budget.deadline);
        if (!signature_decision.accepted)
        {
            budget.key_resolution_locally_denied = signature_decision.status == 503U;
            if (!key_status_is_unknown(signature_decision))
            {
                cannot_be_verified(sender_domain);
            }
            return false;
        }
        // EVT-1: a fetched event reaches the structural auth rules below, which
        // only see that a restricted join's authorising-server signature is
        // present. Verify it with a key this server resolves, as /send does.
        // Several candidate keys may be tried, each possibly a remote fetch, so
        // none starts after the backfill deadline (504: the event stays
        // unresolved and is retried like any other deadline expiry). The
        // budget's overload flag is taken from the decision (503: a candidate
        // was locally denied and none verified), not from whichever lookup
        // happened to run last.
        auto const authorising = federation::verify_join_authorising_server_signature(
            parsed.value, policy,
            [&runtime, origin](std::string_view server_name, std::string_view authorising_key_id) {
                return federation::resolve_verification_key_caused_by(runtime.federation, origin, server_name,
                                                                      authorising_key_id);
            },
            budget.deadline);
        if (!authorising.accepted)
        {
            budget.key_resolution_locally_denied = authorising.status == 503U;
            if (!key_status_is_unknown(authorising))
            {
                auto const signature = federation::join_authorising_signature_key(parsed.value);
                cannot_be_verified(signature.has_value() ? std::string_view{signature->server_name}
                                                         : std::string_view{sender_domain});
            }
            return false;
        }

        // Everything below reads or writes the store, and no network call follows: hold the room stripe
        // and runtime.mutex from here to the end. Callers run this with the lock released (the signature
        // checks above may fetch keys), so the authorization reads would otherwise race a concurrent
        // insertion into the event table.
        auto const stripe = std::hash<std::string>{}(std::string{room_id}) % room_mutex_stripe_count;
        auto stripe_guard = std::unique_lock{runtime.room_stripe_mutexes[stripe]};
        auto global_guard = RuntimeLock{runtime.mutex};

        auto const envelope_opt = federation::parse_inbound_pdu_envelope(stored_json, policy.id);
        if (!envelope_opt.has_value())
        {
            return false;
        }
        auto const& envelope = *envelope_opt;
        // ADR-0583: whatever the mode, a fetched event builds on its own room only.
        if (database::find_event_in_other_room(runtime.database.persistent_store, room_id, envelope.prev_event_ids)
                .has_value())
        {
            return false;
        }

        auto const third_party_invite_token = [&effective_pdu]() -> std::string {
            auto const* pdu_obj = std::get_if<canonicaljson::Object>(&effective_pdu.storage());
            auto const* content = pdu_obj == nullptr ? nullptr : object_member_as_object(*pdu_obj, "content");
            auto const* third_party_invite =
                content == nullptr ? nullptr : object_member_as_object(*content, "third_party_invite");
            auto const* signed_obj =
                third_party_invite == nullptr ? nullptr : object_member_as_object(*third_party_invite, "signed");
            auto const* token = signed_obj == nullptr ? nullptr : string_member(*signed_obj, "token");
            return token == nullptr ? std::string{} : *token;
        }();

        // ADR-0064 phase C: an auth_event this server cannot resolve at all stays
        // a gap. The event is dropped (never used as state) and fetched again
        // once that auth event is here.
        //
        // Spec: server-server-api.md "Checks performed on receipt of a PDU"
        // steps 4 and 5, and "Rejection". An event whose auth_events resolve but
        // are not a permitted selection, name a rejected event (room version
        // auth rule 2.3) or deny the event is REJECTED, not dropped: it is stored
        // with status `rejected` and an after-state equal to its state-before, so
        // an event that names it as a prev_event can still be placed, while it
        // never alters state.
        enum class BackfillOutcome : std::uint8_t
        {
            accepted,
            rejected,
        };
        auto outcome = BackfillOutcome::accepted;
        auto outcome_reason = std::string{};

        auto const selection_check = validate_auth_events_selection(
            runtime.database.persistent_store, room_id, effective_pdu, policy, envelope.event_type, envelope.sender,
            envelope.state_key, third_party_invite_token, envelope.auth_event_ids);
        if (selection_check == AuthEventsSelectionCheck::unresolvable)
        {
            if (std::ranges::any_of(envelope.auth_event_ids, [&budget](std::string const& id) {
                    return budget.is_unverifiable(id);
                }))
            {
                cannot_be_verified(std::string_view{});
            }
            return false;
        }
        if (selection_check == AuthEventsSelectionCheck::disallowed)
        {
            outcome = BackfillOutcome::rejected;
            outcome_reason = "auth_events selection is not permitted for this event";
        }
        if (outcome == BackfillOutcome::accepted && events::join_names_another_user(effective_pdu))
        {
            outcome = BackfillOutcome::rejected; // ADR-0612
            outcome_reason = "a join must be sent by the user joining";
        }
        auto auth_events_map = build_auth_event_map_from_entries(
            runtime.database.persistent_store,
            state_entries_from_named_events(runtime.database.persistent_store, envelope.auth_event_ids),
            envelope.sender, envelope.state_key.value_or(std::string{}), envelope.event_type, third_party_invite_token,
            events::join_authorising_user(effective_pdu));
        if (policy.create_event_is_room_id && std::holds_alternative<std::nullptr_t>(auth_events_map.create.storage()))
        {
            auth_events_map.create = create_event_json_for_room(runtime.database.persistent_store, room_id);
        }
        if (outcome == BackfillOutcome::accepted)
        {
            auto const auth_events_decision =
                events::authorize_event_against_auth_events(effective_pdu, policy, auth_events_map);
            if (!auth_events_decision.allowed)
            {
                outcome = BackfillOutcome::rejected;
                outcome_reason = "event auth denied against its own auth_events: " + auth_events_decision.reason;
            }
        }

        // The state before the event, computed from its prev_events wherever that is possible. `listed_state_before`
        // is one peer's word, so it is used only where a prev_event has no state here, and it is marked (ADR-0917).
        // It adds to the states of the prev_events that have one, and never replaces them (ADR-0956).
        auto const resolution_limits = state_resolution_limits(runtime.config.security().federation.state_resolution);
        auto state_before =
            listed_state_before.has_value()
                ? compute_state_before_with_list(runtime.database.persistent_store, room_id, policy,
                                                 envelope.prev_event_ids, *listed_state_before, resolution_limits)
                : compute_state_before(runtime.database.persistent_store, room_id, policy, envelope.prev_event_ids,
                                       resolution_limits);
        // ADR-0069: historical state events pulled in by the /state_ids
        // fallback may have prev_events whose state groups are not recorded
        // locally. Only for events fetched through /event_auth may we then
        // store the event on the strength of its own auth_events alone.
        // ADR-0070: the state before such an event stays unknown, so it is
        // stored as a true outlier with no after-state (see below).
        auto const state_before_known = state_before.ok;
        if (!state_before_known && !allow_auth_events_only)
        {
            return false;
        }

        auto const existing = runtime.database.persistent_store.events.find(envelope.event_id);
        auto const is_stored = existing != runtime.database.persistent_store.events.end();
        // Room versions 1 and 2 do not derive event IDs from content, so a
        // matching ID alone does not prove it is the same event.
        if (is_stored && existing->room_id != room_id)
        {
            return false;
        }

        // Receipt steps 5 and 6. With no local state-before the auth_events check above is the only one
        // that can run. An event already rejected, there or when it was first stored, needs no second verdict.
        //
        // Spec "Soft failure" (F-16, ADR-0371): an event fetched to fill a gap is newly received like any other, so it
        // is also checked against the current state. Read paths withhold by status, and an event with a state group
        // would otherwise reach clients however it evaded a ban. It keeps its state group and takes part in state
        // resolution; a backfilled event never becomes a forward extremity. With no state-before there is no group
        // either, and nothing shows such an event to a client.
        auto soft_failed = false;
        auto withheld = false;
        if (state_before_known && outcome == BackfillOutcome::accepted && !(is_stored && existing->status == "rejected"))
        {
            auto judgement = judge_on_room_state(runtime.database.persistent_store, room_id, policy, effective_pdu,
                                                 envelope, third_party_invite_token, state_before);
            withheld = judgement.verdict == StateVerdict::withheld;
            soft_failed = withheld || judgement.verdict == StateVerdict::soft_failed;
            if (soft_failed)
            {
                LOG_INFO("Fetched event soft failed; event_id=" + envelope.event_id +
                         " room_id=" + std::string{room_id} + " reason=" + judgement.reason);
            }
            if (judgement.verdict == StateVerdict::rejected)
            {
                outcome = BackfillOutcome::rejected;
            }
            outcome_reason = std::move(judgement.reason);
        }

        // ADR-0070: with no known state-before there is no after-state to
        // record. Deriving one from the event's own auth_events would hand any
        // descendant a thin, origin-chosen state-before instead of the room's
        // real prior state; a PDU that builds on this outlier must fetch the
        // state at it instead (collect_missing_pdu_references treats a
        // prev_event with no state group as missing).
        auto const state_after = [&]() -> std::optional<std::vector<database::PersistentStateGroupStateEntry>> {
            if (!state_before_known)
            {
                return std::nullopt;
            }
            if (outcome == BackfillOutcome::rejected || withheld)
            {
                return state_before.state;
            }
            return compute_state_after(state_before.state, envelope.event_id, envelope.event_type, envelope.state_key);
        }();

        // Stores the event, or the new status of one stored already, with its state group in one transaction
        // (ADR-0952). A fetched event never becomes a forward extremity and never changes current state itself.
        auto const store_fetched =
            [&](database::PersistentEvent event,
                std::optional<std::vector<database::PersistentStateGroupStateEntry>> after) -> bool {
            auto const ordering = event.stream_ordering;
            auto received = ReceivedEvent{};
            received.event = std::move(event);
            if (after.has_value())
            {
                received.state_before = state_before;
                received.state_after = std::move(*after);
            }
            auto const stored = store_received_event(
                runtime.database.persistent_store, policy, std::move(received),
                state_resolution_limits(runtime.config.security().federation.state_resolution), ordering,
                [&](std::vector<database::PreparedStatement> const& statements, bool writes_shared_rows) {
                    if (writes_shared_rows)
                    {
                        return database::commit_persistent_transaction(runtime.database.persistent_store, statements);
                    }
                    auto const released = RuntimeLockRelease{global_guard};
                    return database::commit_persistent_transaction(runtime.database.persistent_store, statements);
                });
            if (!stored)
            {
                log_event_not_stored("A fetched event or its state could not be stored; event_id=" + envelope.event_id +
                                     " room_id=" + std::string{room_id});
            }
            return static_cast<bool>(stored);
        };

        if (is_stored)
        {
            // ADR-0070: an event already stored with no state group (an
            // /event_auth outlier, or an event older than ADR-0064's state
            // groups) gains one once the state before it is known and it
            // passes auth against that state. It keeps its stored status. One
            // that fails is left without state, so nothing can build on it.
            //
            // Spec: server-server-api.md "Rejection" (ADR-0256): a rejected
            // event's after-state is its state-before, not updated with the
            // event. One stored rejected with no state group (judged against
            // its own auth_events while its state-before was unknown) gets that
            // state group now that the state before it is known, and keeps its
            // status, so an event naming it as a prev_event can be placed.
            if (existing->status == "rejected")
            {
                return !state_before_known ||
                       event_has_state_group(runtime.database.persistent_store, envelope.event_id) ||
                       store_fetched(*existing, state_before.state);
            }
            if (!state_after.has_value() || event_has_state_group(runtime.database.persistent_store, envelope.event_id))
            {
                return true;
            }
            if (outcome == BackfillOutcome::rejected || withheld)
            {
                LOG_WARNING("Stored event failed auth against its now-known state-before; left without state; "
                            "event_id=" +
                            envelope.event_id + " room_id=" + std::string{room_id} + " reason=" + outcome_reason);
                return false;
            }
            // A state group makes an outlier visible to read paths, so the outcome of the check above is recorded
            // with it. Any other status was decided when the event was received.
            auto placed = *existing;
            if (soft_failed && placed.status == "outlier")
            {
                placed.status = "soft_failed";
            }
            return store_fetched(std::move(placed), state_after);
        }

        [[maybe_unused]] auto const [stream_ordering, sync_stream_id] = [&]() {
            auto const ordering = allocate_stream_ordering(runtime.database);
            auto const sync_id = database::allocate_sync_stream_id(runtime.database.persistent_store);
            return std::make_pair(ordering, sync_id);
        }();
        // ADR-0247: the commit below releases runtime.mutex; until the event is
        // applied, no sync position may pass its ordering.
        auto pending_ordering = std::optional<PublishedStreamOrdering>{std::in_place, runtime, stream_ordering};

        auto event = database::PersistentEvent{};
        event.event_id = envelope.event_id;
        event.room_id = std::string{room_id};
        event.sender_user_id = envelope.sender;
        event.json = std::move(stored_json);
        event.depth = envelope.depth;
        event.stream_ordering = stream_ordering;
        event.prev_event_ids = envelope.prev_event_ids;
        event.auth_event_ids = envelope.auth_event_ids;
        event.signatures = envelope.signatures;
        event.status = outcome == BackfillOutcome::rejected ? "rejected" : soft_failed ? "soft_failed" : "outlier";

        if (outcome == BackfillOutcome::rejected)
        {
            LOG_WARNING("Backfilled event rejected at state-before check; event_id=" + envelope.event_id +
                        " room_id=" + std::string{room_id} + " reason=" + outcome_reason);
        }

        if (!store_fetched(std::move(event), state_after))
        {
            return false;
        }
        pending_ordering.reset();
        // The visible position may have moved past later events that were held
        // back behind this one; wake the syncs that wait for them.
        if (runtime.sync_notifier != nullptr)
        {
            runtime.sync_notifier->publish(visible_stream_position(runtime.database),
                                           runtime.database.persistent_store.next_sync_stream_id);
        }
        return true;
    }

    // The rejected events a list of state is examined for again, at most. An honest list names few: each is an event
    // this server alone judged on a state it did not have.
    constexpr auto max_reconsidered_rejections = std::size_t{100U};

    // A list of state may name an event this server rejected. Spec: rooms/v10.md "Rejected events" -- a server may
    // have rejected an event for the state before it that others, with another state there, accepted. What makes a
    // rejection hold everywhere is the event's own auth_events (receipt step 4). So each event of `event_ids` stored
    // `rejected` is judged by those again, its auth events first; one that passes was rejected only for the state before
    // it, and is `soft_failed` from now on: still withheld from every client, but no reason to refuse the list
    // (ADR-0918). One that fails stays rejected. Takes the room stripe and runtime.mutex itself.
    auto reconsider_rejected_events(HomeserverRuntime& runtime, std::string_view room_id,
                                    rooms::RoomVersionPolicy const& policy, std::vector<std::string> const& event_ids)
        -> void
    {
        auto const stripe = std::hash<std::string>{}(std::string{room_id}) % room_mutex_stripe_count;
        auto stripe_guard = std::unique_lock{runtime.room_stripe_mutexes[stripe]};
        auto global_guard = RuntimeLock{runtime.mutex};
        auto& store = runtime.database.persistent_store;
        auto rejected = std::vector<std::pair<std::uint64_t, std::string>>{};
        for (auto const& id : event_ids)
        {
            auto const event = store.events.find(id);
            if (event != store.events.end() && event->room_id == room_id && event->status == "rejected")
            {
                rejected.emplace_back(event->depth, id);
            }
        }
        std::ranges::sort(rejected);
        if (rejected.size() > max_reconsidered_rejections)
        {
            rejected.resize(max_reconsidered_rejections);
        }
        for (auto const& entry : rejected)
        {
            auto const event = store.events.find(entry.second);
            auto const envelope = federation::parse_inbound_pdu_envelope(event->json, policy.id);
            auto const parsed = canonicaljson::parse_lossless(event->json);
            if (!envelope.has_value() || parsed.error != canonicaljson::ParseError::none ||
                events::join_names_another_user(parsed.value))
            {
                continue;
            }
            auto const token = events::third_party_invite_token(parsed.value);
            if (validate_auth_events_selection(store, room_id, parsed.value, policy, envelope->event_type,
                                               envelope->sender, envelope->state_key, token,
                                               event->auth_event_ids) != AuthEventsSelectionCheck::ok)
            {
                continue;
            }
            auto map = build_auth_event_map_from_entries(
                store, state_entries_from_named_events(store, event->auth_event_ids), envelope->sender,
                envelope->state_key.value_or(std::string{}), envelope->event_type, token,
                events::join_authorising_user(parsed.value));
            if (policy.create_event_is_room_id && std::holds_alternative<std::nullptr_t>(map.create.storage()))
            {
                map.create = create_event_json_for_room(store, room_id);
            }
            if (!events::authorize_event_against_auth_events(parsed.value, policy, map).allowed)
            {
                continue;
            }
            if (!database::set_event_status(store, entry.second, "soft_failed"))
            {
                LOG_WARNING("Could not change the status of a rejected event; event_id=" + entry.second +
                            " room_id=" + std::string{room_id});
                continue;
            }
            LOG_INFO("An event rejected for the state before it is soft failed now that a server lists it as state; "
                     "event_id=" +
                     entry.second + " room_id=" + std::string{room_id});
        }
    }

    // ADR-0064 phase C / ADR-0069 option A: /state_ids fallback. When
    // /get_missing_events and per-event fetches cannot close the gap, ask the
    // origin for the resolved state at a missing prev_event. Fetch and verify
    // the named state and auth events; for historical state events whose
    // prev_events have no recorded state groups, fall back to /event_auth to
    // obtain their full auth chain and store them as auth-events-only outliers.
    // Returns the state before the target event as the origin lists it, every
    // event of it verified and stored; nullopt when it cannot be used.
    //
    // ADR-0956: a listed event that this server cannot verify, and that is not
    // the origin's own, is left out. Its key gets the event held for it here, if
    // any: without that a member could take the power levels out of the state by
    // changing them with a key he withholds from this server.
    [[nodiscard]] auto fetch_listed_state(HomeserverRuntime& runtime, std::string_view room_id, std::string_view origin,
                                          std::string_view target_event_id, rooms::RoomVersionPolicy const& policy,
                                          std::size_t& outbound_calls, std::size_t& snapshot_calls,
                                          BackfillBudget& budget, HeldPdus const& held)
        -> std::optional<std::vector<database::PersistentStateGroupStateEntry>>
    {
        auto const& limits = runtime.federation.config.backfill;
        if (outbound_calls >= limits.max_outbound_calls || !budget.can_begin_call())
        {
            return std::nullopt;
        }

        auto const state_ids = fetch_state_ids(runtime, room_id, origin, target_event_id, outbound_calls, budget);
        if (!state_ids.has_value())
        {
            return std::nullopt;
        }
        auto const& [pdu_ids, auth_chain_ids] = *state_ids;

        if (pdu_ids.size() > limits.max_state_ids || auth_chain_ids.size() > limits.max_auth_chain_ids)
        {
            LOG_WARNING(
                "backfill_state_ids_snapshot: oversized /state_ids response rejected; room_id=" + std::string{room_id} +
                " target_event_id=" + std::string{target_event_id} + " pdu_ids=" + std::to_string(pdu_ids.size()) +
                " auth_chain_ids=" + std::to_string(auth_chain_ids.size()));
            return std::nullopt;
        }

        auto needed_ids = std::vector<std::string>{};
        needed_ids.reserve(pdu_ids.size() + auth_chain_ids.size());
        {
            auto seen = std::unordered_set<std::string>{};
            // The auth chain is asked for first: a state event's own auth events
            // are what it is judged against, and an auth chain the origin cannot
            // supply must end the attempt before anything is stored.
            for (auto const& id : auth_chain_ids)
            {
                if (!budget.within_deadline() || budget.key_resolution_locally_denied)
                {
                    return std::nullopt;
                }
                if (id != target_event_id && seen.insert(id).second)
                {
                    needed_ids.push_back(id);
                }
            }
            for (auto const& id : pdu_ids)
            {
                if (id != target_event_id && seen.insert(id).second)
                {
                    needed_ids.push_back(id);
                }
            }
        }

        // Snapshot materialisation keeps its own per-PDU call ceiling, while
        // the shared budget below still bounds the entire recovery attempt.
        if (needed_ids.size() > limits.max_snapshot_events)
        {
            LOG_WARNING("backfill_state_ids_snapshot: snapshot too large to materialise; room_id=" +
                        std::string{room_id} + " target_event_id=" + std::string{target_event_id} +
                        " needed_events=" + std::to_string(needed_ids.size()));
            return std::nullopt;
        }

        // Spec: server-server-api.md GET /state_ids names the events; GET /event/{eventId}
        // is the spec's way to fetch one. Phase 1 fetches every named event this
        // server lacks that way (a PDU already held from this recovery is not
        // fetched again). Nothing is stored until all of them are in hand, so an
        // event the origin cannot supply (a gap in the auth chain, a state event
        // it will not serve) ends the attempt with nothing stored. The fetches
        // are bounded by max_snapshot_outbound_calls and the shared budget.
        // ADR-0760: a listed state event the origin already failed to supply in this recovery, and that is neither
        // held nor stored since, means this snapshot cannot be completed. End it before fetching any of the others,
        // which phase 1 would fetch only to discard. The failure itself was logged when it happened.
        if (!budget.unsupplied_events.empty())
        {
            auto const stripe = std::hash<std::string>{}(std::string{room_id}) % room_mutex_stripe_count;
            for (auto const& id : needed_ids)
            {
                if (!budget.origin_did_not_supply(id) || held.find(id) != held.end())
                {
                    continue;
                }
                {
                    auto stripe_guard = std::unique_lock{runtime.room_stripe_mutexes[stripe]};
                    auto global_guard = RuntimeLock{runtime.mutex};
                    if (runtime.database.persistent_store.events.contains(id))
                    {
                        continue;
                    }
                }
                LOG_DEBUG("backfill_state_ids_snapshot: a listed event was already not supplied in this recovery; "
                          "room_id=" +
                          std::string{room_id} + " target_event_id=" + std::string{target_event_id} +
                          " event_id=" + id);
                return std::nullopt;
            }
        }

        struct SnapshotFetch final
        {
            std::string id{};
            std::string json{};
            std::uint64_t depth{};
        };
        auto fetched = std::vector<SnapshotFetch>{};
        for (auto const& id : needed_ids)
        {
            if (!budget.within_deadline() || budget.key_resolution_locally_denied)
            {
                return std::nullopt;
            }
            if (budget.may_leave_out(id, origin))
            {
                continue;
            }
            {
                auto const stripe = std::hash<std::string>{}(std::string{room_id}) % room_mutex_stripe_count;
                auto stripe_guard = std::unique_lock{runtime.room_stripe_mutexes[stripe]};
                auto global_guard = RuntimeLock{runtime.mutex};
                // Already stored: it was verified when stored, or was created
                // here. ADR-0070: an /event_auth outlier has no state group,
                // so testing for one would re-fetch and re-verify it on every
                // later snapshot that names it. The snapshot is built below
                // from the stored copies, which are checked for room, rejected
                // status and state-event shape there.
                if (runtime.database.persistent_store.events.contains(id))
                {
                    continue;
                }
            }
            auto json = std::string{};
            if (auto const held_pdu = held.find(id); held_pdu != held.end())
            {
                json = held_pdu->second.json;
            }
            else
            {
                if (snapshot_calls >= limits.max_snapshot_outbound_calls)
                {
                    return std::nullopt;
                }
                auto supplied =
                    fetch_snapshot_event_by_id(runtime, room_id, origin, id, policy, snapshot_calls, budget);
                if (!supplied.has_value())
                {
                    budget.unsupplied_events.emplace(id);
                    LOG_WARNING("backfill_state_ids_snapshot: a listed event could not be fetched with /event; "
                                "room_id=" +
                                std::string{room_id} + " target_event_id=" + std::string{target_event_id} +
                                " event_id=" + id);
                    return std::nullopt;
                }
                json = std::move(*supplied);
            }
            auto const parsed_envelope = federation::parse_inbound_pdu_envelope(json, policy.id);
            fetched.push_back(
                {id, std::move(json),
                 parsed_envelope.has_value() ? parsed_envelope->depth : std::numeric_limits<std::uint64_t>::max()});
        }

        // Phase 2: store in ascending depth, so an event's auth events and
        // prev_events are in place before it is judged. Every event is verified
        // (signature, hash, auth) exactly as one from /get_missing_events.
        // Everything the list names is in hand, so what of it was rejected here is judged first: an event that names a
        // rejected one in its auth_events is rejected itself.
        reconsider_rejected_events(runtime, room_id, policy, needed_ids);
        std::ranges::stable_sort(fetched, std::ranges::less{}, &SnapshotFetch::depth);
        for (auto const& entry : fetched)
        {
            if (!budget.within_deadline() || budget.key_resolution_locally_denied)
            {
                return std::nullopt;
            }
            auto const& id = entry.id;
            auto const& json = entry.json;
            if (verify_and_store_backfilled_event(runtime, room_id, origin, json, policy, budget))
            {
                continue;
            }

            if (budget.may_leave_out(id, origin))
            {
                LOG_WARNING("backfill_state_ids_snapshot: a listed event cannot be verified here and is left out; "
                            "room_id=" +
                            std::string{room_id} + " event_id=" + id);
                continue;
            }

            // ADR-0069 option A: an event whose prev_events have no recorded
            // state groups is a normal historical gap, not a failure. Verify it
            // against its own auth_events alone and store it as an outlier with
            // no after-state (ADR-0070). If every prev_event does have a state
            // group the failure is for another reason (forged signature, bad
            // auth_events, ...) and the snapshot is rejected at once.
            auto prev_events_known = false;
            {
                auto const stripe = std::hash<std::string>{}(std::string{room_id}) % room_mutex_stripe_count;
                auto stripe_guard = std::unique_lock{runtime.room_stripe_mutexes[stripe]};
                auto global_guard = RuntimeLock{runtime.mutex};
                prev_events_known = prev_events_have_state_groups(runtime.database.persistent_store, policy, json);
            }
            if (prev_events_known)
            {
                LOG_WARNING(
                    "backfill_state_ids_snapshot: snapshot event failed verification despite known state-before; "
                    "room_id=" +
                    std::string{room_id} + " event_id=" + id);
                return std::nullopt;
            }
            if (verify_and_store_backfilled_event(runtime, room_id, origin, json, policy, budget, std::nullopt, true) ||
                budget.may_leave_out(id, origin))
            {
                continue;
            }

            // Last resort: its own auth events are not here either, and the
            // origin did not name them. /event_auth returns the full auth chain
            // in one call. Verify and store each returned PDU against its own
            // auth_events alone, then retry the event. A deployment whose peers
            // do not serve /event_auth ends here with the snapshot rejected
            // fail-closed.
            auto const auth_pdus = fetch_event_auth(runtime, room_id, origin, id, snapshot_calls, budget);
            if (!auth_pdus.has_value())
            {
                LOG_WARNING("backfill_state_ids_snapshot: /event_auth fallback failed; room_id=" +
                            std::string{room_id} + " event_id=" + id);
                return std::nullopt;
            }
            // C30: the answer is limited in entry count as /state_ids is, and each entry must be a well-formed PDU
            // (no event_id member in a reference-hash room) before anything is looked up or verified.
            if (auth_pdus->size() > limits.max_auth_chain_ids)
            {
                LOG_WARNING("backfill_state_ids_snapshot: /event_auth answer exceeds the auth chain limit; room_id=" +
                            std::string{room_id} + " event_id=" + id);
                return std::nullopt;
            }
            for (auto const& auth_json : *auth_pdus)
            {
                if (!budget.within_deadline() || budget.key_resolution_locally_denied)
                {
                    return std::nullopt;
                }
                if (!returned_pdu_is_well_formed(auth_json, policy))
                {
                    LOG_WARNING("backfill_state_ids_snapshot: malformed /event_auth entry; room_id=" +
                                std::string{room_id} + " snapshot_event_id=" + id);
                    return std::nullopt;
                }
                auto const auth_event = federation::parse_inbound_pdu_envelope(auth_json, policy.id);
                if (!auth_event.has_value() ||
                    (!verify_and_store_backfilled_event(runtime, room_id, origin, auth_json, policy, budget,
                                                        std::nullopt, true) &&
                     !budget.may_leave_out(auth_event->event_id, origin)))
                {
                    LOG_WARNING("backfill_state_ids_snapshot: auth-chain PDU failed verification; room_id=" +
                                std::string{room_id} + " snapshot_event_id=" + id);
                    return std::nullopt;
                }
            }
            if (!verify_and_store_backfilled_event(runtime, room_id, origin, json, policy, budget, std::nullopt,
                                                   true) &&
                !budget.may_leave_out(id, origin))
            {
                LOG_WARNING("backfill_state_ids_snapshot: snapshot event failed verification after /event_auth "
                            "fallback; room_id=" +
                            std::string{room_id} + " event_id=" + id);
                return std::nullopt;
            }
        }

        // Build the verified snapshot state from pdu_ids. Each pdu_id names a
        // state event in the resolved state at the target event.
        auto snapshot_state = std::vector<database::PersistentStateGroupStateEntry>{};
        {
            auto const stripe = std::hash<std::string>{}(std::string{room_id}) % room_mutex_stripe_count;
            auto stripe_guard = std::unique_lock{runtime.room_stripe_mutexes[stripe]};
            auto global_guard = RuntimeLock{runtime.mutex};
            snapshot_state.reserve(pdu_ids.size());
            auto seen_keys = std::unordered_set<std::string>{};
            for (auto const& id : pdu_ids)
            {
                if (!budget.within_deadline() || budget.key_resolution_locally_denied)
                {
                    return std::nullopt;
                }
                if (id == target_event_id)
                {
                    continue;
                }
                if (budget.may_leave_out(id, origin) && !runtime.database.persistent_store.events.contains(id))
                {
                    auto const& left_out = budget.unverifiable_events.at(id);
                    if (!left_out.state_key.has_value() ||
                        !seen_keys.insert(left_out.event_type + '\0' + *left_out.state_key).second)
                    {
                        LOG_WARNING("backfill_state_ids_snapshot: an unverifiable event is no state event, or another "
                                    "is listed for its key; room_id=" +
                                    std::string{room_id} + " event_id=" + id);
                        return std::nullopt;
                    }
                    if (auto held_here = database::find_current_state_event_id(
                            runtime.database.persistent_store, room_id, left_out.event_type, *left_out.state_key);
                        held_here.has_value())
                    {
                        snapshot_state.push_back({{}, left_out.event_type, *left_out.state_key, std::move(*held_here)});
                    }
                    continue;
                }
                auto const it = runtime.database.persistent_store.events.find(id);
                if (it == runtime.database.persistent_store.events.end())
                {
                    return std::nullopt;
                }
                if (it->room_id != room_id)
                {
                    LOG_WARNING("backfill_state_ids_snapshot: snapshot event belongs to a different room; room_id=" +
                                std::string{room_id} + " event_id=" + id + " event_room_id=" + it->room_id);
                    return std::nullopt;
                }
                // Spec: server-server-api.md "Rejection" — a rejected event must
                // never be used as state. One rejected here only for the state
                // before it is no longer `rejected` at this point (see above). Soft-failed events, by contrast, still
                // take part in state resolution (spec "Soft failure"), so they
                // are permitted in a /state_ids snapshot.
                if (it->status == "rejected")
                {
                    LOG_WARNING("backfill_state_ids_snapshot: snapshot event was previously rejected; room_id=" +
                                std::string{room_id} + " event_id=" + id);
                    return std::nullopt;
                }
                auto const parsed = canonicaljson::parse_lossless(it->json);
                if (parsed.error != canonicaljson::ParseError::none)
                {
                    return std::nullopt;
                }
                auto const* obj = std::get_if<canonicaljson::Object>(&parsed.value.storage());
                if (obj == nullptr)
                {
                    return std::nullopt;
                }
                auto const* type = string_member(*obj, "type");
                auto const* state_key = string_member(*obj, "state_key");
                if (type == nullptr || state_key == nullptr)
                {
                    LOG_WARNING("backfill_state_ids_snapshot: snapshot event is not a state event; room_id=" +
                                std::string{room_id} + " event_id=" + id);
                    return std::nullopt;
                }
                auto const key = *type + '\0' + *state_key;
                if (!seen_keys.insert(key).second)
                {
                    LOG_WARNING("backfill_state_ids_snapshot: duplicate (type, state_key) in snapshot; room_id=" +
                                std::string{room_id} + " key=" + *type + " / " + *state_key);
                    return std::nullopt;
                }
                snapshot_state.push_back({{}, *type, *state_key, id});
            }
        }

        return snapshot_state;
    }

    // Places the target event on the state its server lists before it (fetch_listed_state). Returns true when the
    // target was stored.
    [[nodiscard]] auto backfill_state_ids_snapshot(HomeserverRuntime& runtime, std::string_view room_id,
                                                   std::string_view origin, std::string_view target_event_id,
                                                   rooms::RoomVersionPolicy const& policy, std::size_t& outbound_calls,
                                                   std::size_t& snapshot_calls, BackfillBudget& budget,
                                                   HeldPdus const& held) -> bool
    {
        auto const snapshot_state = fetch_listed_state(runtime, room_id, origin, target_event_id, policy,
                                                       outbound_calls, snapshot_calls, budget, held);
        if (!snapshot_state.has_value())
        {
            return false;
        }
        auto const& limits = runtime.federation.config.backfill;
        if (snapshot_calls >= limits.max_snapshot_outbound_calls || !budget.can_begin_call())
        {
            return false;
        }
        auto const target_json =
            fetch_snapshot_event_by_id(runtime, room_id, origin, target_event_id, policy, snapshot_calls, budget);
        if (!target_json.has_value())
        {
            return false;
        }

        return verify_and_store_backfilled_event(runtime, room_id, origin, *target_json, policy, budget,
                                                 snapshot_state);
    }

    // Returns `events` ordered by ascending `depth`, keeping the response order
    // among equal depths. An event whose envelope does not parse sorts last; it
    // will fail verification anyway.
    [[nodiscard]] auto order_by_ascending_depth(std::vector<std::string> const& events,
                                                rooms::RoomVersionPolicy const& policy) -> std::vector<std::string>
    {
        struct DepthKeyed
        {
            std::uint64_t depth{};
            std::string json{};
        };
        auto keyed = std::vector<DepthKeyed>{};
        keyed.reserve(events.size());
        for (auto const& json : events)
        {
            auto const envelope = federation::parse_inbound_pdu_envelope(json, policy.id);
            keyed.push_back({envelope.has_value() ? envelope->depth : std::numeric_limits<std::uint64_t>::max(), json});
        }
        std::ranges::stable_sort(keyed, std::ranges::less{}, &DepthKeyed::depth);
        auto ordered = std::vector<std::string>{};
        ordered.reserve(keyed.size());
        for (auto& entry : keyed)
        {
            ordered.push_back(std::move(entry.json));
        }
        return ordered;
    }

    // How many of this room's forward extremities a /get_missing_events request
    // names as events this server already has (`earliest_events`). A request
    // body is not the place to dump a room's whole extremity set.
    constexpr auto max_earliest_events_named = std::size_t{10U};

    // Keeps a fetched PDU that could not be placed yet for the rest of this
    // recovery. At most `max_held` are kept; a remote that returns more has the
    // rest dropped, which are fetched again if still needed.
    auto hold_unplaced_pdu(HeldPdus& held, std::string const& json, rooms::RoomVersionPolicy const& policy,
                           std::size_t max_held) -> void
    {
        if (held.size() >= max_held)
        {
            return;
        }
        auto envelope = federation::parse_inbound_pdu_envelope(json, policy.id);
        if (!envelope.has_value())
        {
            return;
        }
        auto const id = envelope->event_id;
        held.try_emplace(id, HeldPdu{json, std::move(*envelope)});
    }

    // Places held PDUs, lowest depth first, as far as the store now allows,
    // repeating while a pass places any (a child may sort before its parent when
    // the remote lies about depth). Every PDU is verified in full when placed.
    // Returns true when at least one was stored. Network calls: none beyond the
    // key resolution verification does; runtime.mutex is not held across it.
    [[nodiscard]] auto place_held_pdus(HomeserverRuntime& runtime, std::string_view room_id, std::string_view origin,
                                       rooms::RoomVersionPolicy const& policy, BackfillBudget& budget, HeldPdus& held)
        -> bool
    {
        auto stored_any = false;
        auto progress = true;
        for (auto passes_left = held.size() + 1U; progress && passes_left > 0U && !held.empty(); --passes_left)
        {
            progress = false;
            auto order = std::vector<std::pair<std::uint64_t, std::string>>{};
            order.reserve(held.size());
            for (auto const& [id, pdu] : held)
            {
                order.emplace_back(pdu.envelope.depth, id);
            }
            std::ranges::sort(order);
            for (auto const& entry : order)
            {
                if (!budget.within_deadline() || budget.key_resolution_locally_denied)
                {
                    return stored_any;
                }
                auto const pdu = held.find(entry.second);
                if (pdu == held.end())
                {
                    continue;
                }
                if (verify_and_store_backfilled_event(runtime, room_id, origin, pdu->second.json, policy, budget))
                {
                    held.erase(pdu);
                    stored_any = true;
                    progress = true;
                }
            }
        }
        return stored_any;
    }

    // The prev_events the origin must be asked the state at, when
    // /get_missing_events and /event have left `missing_prev` unplaced. A
    // missing prev_event that was fetched but could not be placed is not itself
    // the gap: the gap is what lies before it. Walk back through the held PDUs
    // (a PDU whose own prev_events are all placed is its own target) and return
    // the nearest prev_events nothing held can supply, at most `max_targets`.
    // A prev_event this server cannot verify is no target: the state at it places
    // nothing (ADR-0956). The caller holds the room stripe and runtime.mutex.
    [[nodiscard]] auto state_snapshot_targets(database::PersistentStore const& store, HeldPdus const& held,
                                              BackfillBudget const& budget,
                                              std::vector<std::string> const& missing_prev, std::size_t max_targets)
        -> std::vector<std::string>
    {
        auto targets = std::vector<std::string>{};
        auto visited = std::unordered_set<std::string>{};
        auto queue = missing_prev;
        for (auto next = std::size_t{0U}; next < queue.size() && targets.size() < max_targets; ++next)
        {
            auto const id = queue[next];
            if (!visited.insert(id).second)
            {
                continue;
            }
            auto const pdu = held.find(id);
            if (pdu == held.end())
            {
                targets.push_back(id);
                continue;
            }
            auto const queued_before = queue.size();
            for (auto const& prev : pdu->second.envelope.prev_event_ids)
            {
                if (!event_has_state_group(store, prev))
                {
                    queue.push_back(prev);
                }
            }
            if (queue.size() == queued_before && !budget.is_unverifiable(id))
            {
                targets.push_back(id);
            }
        }
        return targets;
    }

    // Whether one of `prev_event_ids` has no state here and never will, because this server cannot verify it. The
    // caller holds runtime.mutex.
    [[nodiscard]] auto builds_on_unverifiable(database::PersistentStore const& store, BackfillBudget const& budget,
                                              std::vector<std::string> const& prev_event_ids) -> bool
    {
        return std::ranges::any_of(prev_event_ids, [&](std::string const& prev) {
            return budget.is_unverifiable(prev) && !event_has_state_group(store, prev);
        });
    }

    // Places the held PDUs that build on an event this server cannot verify, each on the state its server lists before
    // it, and everything above it that can then be placed; the lowest first, so that the history above an unverifiable
    // event is as complete as the others have it (ADR-0956). One call is left over for the state before the received
    // PDU itself. Returns whether any was stored.
    [[nodiscard]] auto place_above_unverifiable(HomeserverRuntime& runtime, std::string_view room_id,
                                                std::string_view origin, rooms::RoomVersionPolicy const& policy,
                                                std::size_t& outbound_calls, std::size_t& snapshot_calls,
                                                BackfillBudget& budget, HeldPdus& held) -> bool
    {
        auto const& limits = runtime.federation.config.backfill;
        auto stored_any = false;
        auto tried = std::unordered_set<std::string>{};
        while (outbound_calls + 1U < limits.max_outbound_calls && budget.can_begin_call())
        {
            auto lowest = held.end();
            {
                auto const guard = RuntimeLock{runtime.mutex};
                for (auto pdu = held.begin(); pdu != held.end(); ++pdu)
                {
                    if (!budget.is_unverifiable(pdu->first) && !tried.contains(pdu->first) &&
                        (lowest == held.end() || pdu->second.envelope.depth < lowest->second.envelope.depth) &&
                        builds_on_unverifiable(runtime.database.persistent_store, budget,
                                               pdu->second.envelope.prev_event_ids))
                    {
                        lowest = pdu;
                    }
                }
            }
            if (lowest == held.end())
            {
                break;
            }
            tried.insert(lowest->first);
            auto const state = fetch_listed_state(runtime, room_id, origin, lowest->first, policy, outbound_calls,
                                                  snapshot_calls, budget, held);
            if (state.has_value() &&
                verify_and_store_backfilled_event(runtime, room_id, origin, lowest->second.json, policy, budget, state))
            {
                stored_any = true;
                held.erase(lowest);
                std::ignore = place_held_pdus(runtime, room_id, origin, policy, budget, held);
            }
        }
        return stored_any;
    }

    // ADR-0064 phase C: fetch missing prev_events / auth_events from the sending
    // server, verify each returned event, and store the verified events as
    // outliers with state groups so a later ingestion attempt can resolve state.
    // Preserve transient local key denial separately from an unresolved gap.
    [[nodiscard]] auto backfill_missing_pdu_references(HomeserverRuntime& runtime, std::string_view room_id,
                                                       federation::InboundPduEnvelope const& envelope,
                                                       rooms::RoomVersionPolicy const& policy,
                                                       std::chrono::steady_clock::time_point deadline) -> BackfillResult
    {
        auto const stripe = std::hash<std::string>{}(std::string{room_id}) % room_mutex_stripe_count;
        auto collect = [&]() {
            auto stripe_guard = std::unique_lock{runtime.room_stripe_mutexes[stripe]};
            auto global_guard = RuntimeLock{runtime.mutex};
            return collect_missing_pdu_references(runtime.database.persistent_store, envelope);
        };
        auto [missing_auth, missing_prev] = collect();
        if (missing_auth.empty() && missing_prev.empty())
        {
            return {true, false, std::nullopt};
        }

        auto outbound_calls = std::size_t{0U};
        auto snapshot_calls = std::size_t{0U};
        auto const& limits = runtime.federation.config.backfill;
        auto budget = BackfillBudget{0U, limits.max_total_outbound_calls, deadline};
        budget.awaits_late_keys = std::invoke([&] {
            auto const guard = RuntimeLock{runtime.mutex};
            auto const& retained = runtime.database.persistent_store.deferred_pdus;
            auto const row = std::ranges::find(retained, envelope.event_id, &database::PersistentDeferredPdu::event_id);
            return row == retained.end() || row->attempts < max_attempts_awaiting_key;
        });
        auto stored_any = false;
        auto returned_invalid_event = false;
        auto held = HeldPdus{};
        auto const max_held =
            static_cast<std::size_t>(limits.max_missing_events) + static_cast<std::size_t>(limits.max_outbound_calls);

        if (!missing_prev.empty() && outbound_calls < limits.max_outbound_calls && budget.can_begin_call())
        {
            // Spec: server-server-api.md POST /get_missing_events. `latest_events`
            // are "the event IDs to retrieve the previous events for": the PDU
            // whose ancestry is incomplete. The origin walks back from it and
            // does not return the named events themselves. `earliest_events`
            // are "the latest event IDs that the sender already has", which are
            // skipped: this server's forward extremities in the room, never the
            // events it is missing.
            auto earliest_events = [&]() {
                auto stripe_guard = std::unique_lock{runtime.room_stripe_mutexes[stripe]};
                auto global_guard = RuntimeLock{runtime.mutex};
                return database::find_forward_extremities(runtime.database.persistent_store, room_id);
            }();
            std::ranges::sort(earliest_events);
            if (earliest_events.size() > max_earliest_events_named)
            {
                earliest_events.resize(max_earliest_events_named);
            }
            auto const calls_before = budget.calls;
            auto const fetched =
                fetch_get_missing_events(runtime, room_id, envelope.origin, std::vector<std::string>{envelope.event_id},
                                         earliest_events, limits.max_missing_events, budget);
            if (budget.calls != calls_before)
            {
                ++outbound_calls;
            }
            if (fetched.has_value())
            {
                // A backfilled event needs its prev_events' state groups, so
                // parents must be stored before children; the response order
                // is the remote's choice (0.12.13 audit item 9). One that cannot
                // be placed yet is held: it names the gap the state snapshot is
                // asked about below.
                for (auto const& json : order_by_ascending_depth(*fetched, policy))
                {
                    if (!budget.within_deadline() || budget.key_resolution_locally_denied)
                    {
                        break;
                    }
                    // Spec: an event that breaks the PDU format or size limits is rejected
                    // "as usual", and is neither stored nor held. The origin was asked for the
                    // events the gap is made of, so one that is unusable is its answer, and
                    // nothing is fetched to work around it.
                    if (!returned_pdu_is_well_formed(json, policy))
                    {
                        returned_invalid_event = true;
                        continue;
                    }
                    if (verify_and_store_backfilled_event(runtime, room_id, envelope.origin, json, policy, budget))
                    {
                        stored_any = true;
                    }
                    else
                    {
                        hold_unplaced_pdu(held, json, policy, max_held);
                    }
                }
            }
        }

        std::tie(missing_auth, missing_prev) = collect();

        // The origin's /get_missing_events answer held an event that is not a valid PDU. Asking
        // it again by other routes (/event, /state_ids) for the same history would only turn one
        // refusal into many requests, so the PDU stays unplaced (deferred by the caller).
        if (returned_invalid_event)
        {
            LOG_WARNING("Backfill: /get_missing_events returned an invalid event for room_id=" + std::string{room_id} +
                        " event_id=" + envelope.event_id + "; not fetching the history another way");
            return {stored_any, budget.key_resolution_locally_denied, std::nullopt};
        }

        // Fetch what is still missing with GET /event/{eventId}. A PDU already
        // held from /get_missing_events is not fetched again, nor is an event
        // this server already stores (an outlier with no state group): fetching
        // it would verify the very event it has, and it is the state at that
        // event, not its content, that is missing.
        auto const is_stored = [&](std::string const& id) {
            auto stripe_guard = std::unique_lock{runtime.room_stripe_mutexes[stripe]};
            auto global_guard = RuntimeLock{runtime.mutex};
            return runtime.database.persistent_store.events.contains(id);
        };
        auto const fetch_and_place = [&](std::string const& id) {
            if (held.contains(id) || outbound_calls >= limits.max_outbound_calls || !budget.can_begin_call() ||
                is_stored(id))
            {
                return;
            }
            auto const json = fetch_event_by_id(runtime, room_id, envelope.origin, id, policy, outbound_calls, budget);
            if (!json.has_value())
            {
                return;
            }
            if (verify_and_store_backfilled_event(runtime, room_id, envelope.origin, *json, policy, budget))
            {
                stored_any = true;
            }
            else
            {
                hold_unplaced_pdu(held, *json, policy, max_held);
            }
        };
        for (auto const& id : missing_auth)
        {
            fetch_and_place(id);
        }
        for (auto const& id : missing_prev)
        {
            fetch_and_place(id);
        }
        if (place_held_pdus(runtime, room_id, envelope.origin, policy, budget, held))
        {
            stored_any = true;
        }

        std::tie(missing_auth, missing_prev) = collect();

        // ADR-0064 phase C: /state_ids fallback for prev_events that still have
        // no recorded state group after /get_missing_events and /event/{id}.
        // Spec: GET /state_ids returns the state at an event the origin has. The
        // event to ask about is the nearest prev_event nothing fetched can
        // supply (state_snapshot_targets), not a PDU this recovery already holds:
        // once the state at the gap is in, the held PDUs above it are placed.
        auto const targets = [&]() {
            auto stripe_guard = std::unique_lock{runtime.room_stripe_mutexes[stripe]};
            auto global_guard = RuntimeLock{runtime.mutex};
            return state_snapshot_targets(runtime.database.persistent_store, held, budget, missing_prev,
                                          static_cast<std::size_t>(limits.max_outbound_calls));
        }();
        for (auto const& id : targets)
        {
            if (outbound_calls >= limits.max_outbound_calls || !budget.can_begin_call())
            {
                break;
            }
            if (backfill_state_ids_snapshot(runtime, room_id, envelope.origin, id, policy, outbound_calls,
                                            snapshot_calls, budget, held))
            {
                stored_any = true;
                std::ignore = place_held_pdus(runtime, room_id, envelope.origin, policy, budget, held);
            }
        }

        // ADR-0956: an event that cannot be verified here must not stop the ones that can and that build on it.
        if (place_above_unverifiable(runtime, room_id, envelope.origin, policy, outbound_calls, snapshot_calls, budget,
                                     held))
        {
            stored_any = true;
        }

        std::tie(missing_auth, missing_prev) = collect();
        auto listed_state_before = std::optional<std::vector<database::PersistentStateGroupStateEntry>>{};
        auto const builds_on_one = std::invoke([&] {
            auto const guard = RuntimeLock{runtime.mutex};
            return builds_on_unverifiable(runtime.database.persistent_store, budget, missing_prev);
        });
        if (builds_on_one)
        {
            listed_state_before = fetch_listed_state(runtime, room_id, envelope.origin, envelope.event_id, policy,
                                                     outbound_calls, snapshot_calls, budget, held);
            std::tie(missing_auth, missing_prev) = collect();
        }
        if (!missing_auth.empty() || (!missing_prev.empty() && !listed_state_before.has_value()))
        {
            LOG_WARNING("Backfill could not resolve all missing references for room_id=" + std::string{room_id} +
                        " event_id=" + envelope.event_id);
        }
        return {stored_any, budget.key_resolution_locally_denied, std::move(listed_state_before)};
    }

} // namespace

namespace
{

    // When a request that starts now stops fetching missing history for its PDUs (ADR-0949).
    [[nodiscard]] auto pdu_recovery_deadline(HomeserverRuntime const& runtime) -> std::chrono::steady_clock::time_point
    {
        return std::chrono::steady_clock::now() +
               std::chrono::seconds{runtime.federation.config.backfill_timeout_seconds};
    }

    // What this store holds under an inbound PDU's event ID. `runtime.mutex` must be held.
    enum class StoredCopy : std::uint8_t
    {
        none,
        in_room,
        in_other_room,
    };

    [[nodiscard]] auto stored_copy_of(database::PersistentStore const& store, std::string_view room_id,
                                      std::string_view event_id) -> StoredCopy
    {
        auto const existing = store.events.find(event_id);
        if (existing == store.events.end())
        {
            return StoredCopy::none;
        }
        return existing->room_id == room_id ? StoredCopy::in_room : StoredCopy::in_other_room;
    }

    // Whether `event_id` is stored here only as an outlier: fetched because another event named it, never received.
    // Receiving it places it in the room, so it is judged when its own server delivers it (ADR-0919). Not one that
    // is the room's current state (the state a join was answered with is stored as outliers), and not in a room whose
    // state is not kept up to date here, where it could not be judged. `runtime.mutex` must be held.
    [[nodiscard]] auto awaits_its_own_delivery(HomeserverRuntime const& runtime, std::string_view room_id,
                                               std::string_view event_id, std::string_view origin) -> bool
    {
        auto const& store = runtime.database.persistent_store;
        auto const event = store.events.find(event_id);
        // Who delivers is asked first: the other questions read the members and the state of the room.
        if (event == store.events.end() || event->room_id != room_id || event->status != "outlier" || origin.empty() ||
            origin != sender_domain_from_user_id(event->sender_user_id) ||
            !room_state_is_current(store, room_id, runtime.config.server().server_name))
        {
            return false;
        }
        auto is_current_state = false;
        database::for_each_room_state_row(store, room_id, [&](database::PersistentStateEvent const& row) {
            is_current_state = is_current_state || row.event_id == event_id;
        });
        return !is_current_state;
    }

    // The answer for a PDU whose event ID is already stored, or nullopt when it is not to be answered yet: it is to be
    // judged, or its bookkeeping is unfinished (ADR-0285, ADR-0953).
    // Spec: server-server-api.md "PDU Processing Result" -- a PDU with no error "can be considered
    // successfully handled"; this server handled it when it first arrived, and a verdict it then gave (accepted,
    // soft_failed or rejected) is not given again on a re-send. That is a rule of this server and not a consequence
    // of the event ID: the ID fixes the event's own auth events, but the state before it is what this server could
    // compute, or was told, at the time. For the latter see judge_on_room_state. The PDU is answered as handled and
    // neither verified, authorised nor stored again, so a re-send allocates no stream ordering and has no side effect.
    //
    // An outlier has had no such verdict, so it is judged when the server of its sender delivers it (ADR-0919); from
    // any other server it is answered as handled. An event ID held for a different room cannot be the same event
    // (rooms v3 and up derive the ID from the content, room ID included) and is refused. `runtime.mutex` must be held.
    [[nodiscard]] auto answer_for_stored_pdu(HomeserverRuntime& runtime, federation::InboundPduEnvelope const& envelope)
        -> std::optional<federation::PduIngestionResult>
    {
        switch (stored_copy_of(runtime.database.persistent_store, envelope.room_id, envelope.event_id))
        {
        case StoredCopy::none:
            return std::nullopt;
        case StoredCopy::in_room:
            if (awaits_its_own_delivery(runtime, envelope.room_id, envelope.event_id, envelope.origin) ||
                event_is_unfinished(runtime.database.persistent_store, envelope.event_id,
                                    state_resolution_limits(runtime.config.security().federation.state_resolution)))
            {
                return std::nullopt;
            }
            return federation::PduIngestionResult{federation::PduIngestionStatus::already_stored,
                                                  "event already stored"};
        case StoredCopy::in_other_room:
            return federation::PduIngestionResult{federation::PduIngestionStatus::rejected_invalid,
                                                  "event ID is already used by an event in another room"};
        }
        return std::nullopt;
    }

    // Gives a stored event the content of the copy its own server delivered, when all that is stored is the redacted
    // form of a copy another server served damaged. Never undoes a redaction that was applied. False when the store
    // refuses the write.
    [[nodiscard]] auto complete_stored_copy(database::PersistentStore& store, std::string const& event_id,
                                            std::string const& json) -> bool
    {
        auto const event = store.events.find(event_id);
        auto const stored = canonicaljson::parse_lossless(event->json);
        if ((stored.error == canonicaljson::ParseError::none && events::verify_pdu_content_hash(stored.value)) ||
            database::applied_redaction_of(store, event_id).has_value())
        {
            return true;
        }
        return database::replace_event_json(store, event_id, json);
    }

    // The leave a server sends for a user it invited who has not joined, when this server holds no
    // state for the room. nullopt when `envelope` is not that, so the ordinary receipt checks run.
    //
    // It is that only when the event is a leave sent by a user other than its target, the target is a
    // user of this server whose membership is invite, the invite was sent by a user of the sender's own
    // server, and the room's state is not held here (a room whose state is held is judged against it).
    // The sender's signature was verified by the caller. The leave is kept as an outlier, like the
    // invite it replaces: it never enters the room's timeline, because this server is not in the room.
    [[nodiscard]] auto rescind_invite_from_inviter(HomeserverRuntime& runtime,
                                                   federation::InboundPduEnvelope const& envelope,
                                                   std::string const& stored_json)
        -> std::optional<federation::PduIngestionResult>
    {
        auto const target = envelope.state_key.value_or(std::string{});
        if (envelope.event_type != "m.room.member" || target.empty() || envelope.sender == target)
        {
            return std::nullopt;
        }
        auto const parsed = canonicaljson::parse_lossless(stored_json);
        auto const* event = std::get_if<canonicaljson::Object>(&parsed.value.storage());
        auto const* membership = event == nullptr ? nullptr : content_membership(*event);
        if (membership == nullptr || *membership != "leave")
        {
            return std::nullopt;
        }
        auto guard = RuntimeLock{runtime.mutex};
        auto& store = runtime.database.persistent_store;
        // A room whose held state is not current (ADR-0301) takes the rescission path: its invite was
        // stored as an outlier, and ordinary receipt checks would need history this server lacks.
        if (server_name_from_user_id(target) != runtime.config.server().server_name ||
            room_state_is_current(runtime.database.persistent_store, envelope.room_id,
                                  runtime.config.server().server_name))
        {
            return std::nullopt;
        }
        auto const row = std::ranges::find_if(store.memberships, [&](database::PersistentMembership const& current) {
            return current.room_id == envelope.room_id && current.user_id == target;
        });
        if (row == store.memberships.end() || row->membership != "invite")
        {
            return std::nullopt;
        }
        auto const invite = database::find_invite(store, envelope.room_id, target);
        if (!invite.has_value() ||
            server_name_from_user_id(invite->sender_user_id) != server_name_from_user_id(envelope.sender) ||
            (!envelope.origin.empty() && envelope.origin != server_name_from_user_id(envelope.sender)))
        {
            return std::nullopt;
        }

        // Before anything commits: the allocator throws at its ceiling (ADR-0315).
        auto const sync_stream_id = database::allocate_sync_stream_id(store);
        auto const stream_ordering = allocate_stream_ordering(runtime.database);
        auto leave = database::PersistentEvent{};
        leave.event_id = envelope.event_id;
        leave.room_id = envelope.room_id;
        leave.sender_user_id = envelope.sender;
        leave.json = stored_json;
        leave.depth = envelope.depth;
        leave.stream_ordering = stream_ordering;
        leave.prev_event_ids = envelope.prev_event_ids;
        leave.auth_event_ids = envelope.auth_event_ids;
        leave.status = "outlier";
        auto state = std::optional<database::PersistentStateEvent>{
            database::PersistentStateEvent{envelope.room_id, "m.room.member", target, envelope.event_id}
        };
        auto projection = database::MembershipProjection{target, "leave", stream_ordering, std::nullopt};
        if (!database::store_event_with_state(store, std::move(leave), std::move(state), std::move(projection)))
        {
            return federation::PduIngestionResult{federation::PduIngestionStatus::internal_error,
                                                  "invite rescission persistence failed"};
        }
        if (runtime.sync_notifier != nullptr)
        {
            runtime.sync_notifier->publish(visible_stream_position(runtime.database), sync_stream_id);
        }
        return federation::PduIngestionResult{federation::PduIngestionStatus::accepted, {}};
    }

    // MSC4354 (ADR-0854, ADR-0856): records a federated PDU as a sticky event once it is accepted and stored as a
    // timeline event. The caller has judged the PDU `accepted` (never rejected, soft-failed or an outlier) and holds
    // the room stripe and `runtime.mutex`. A state event is never sticky. The received time is this process's clock
    // now, never a time the sender supplied; the stored copy is read back, so an event a redaction already reached (it
    // arrived after its redaction) is judged in its redacted form and gets no row. The worker decides nothing here.
    auto record_sticky_event_of_accepted_pdu(HomeserverRuntime& runtime, federation::InboundPduEnvelope const& envelope)
        -> void
    {
        if (!runtime.config.server().sticky_events.enabled || envelope.state_key.has_value())
        {
            return;
        }
        auto& store = runtime.database.persistent_store;
        auto const stored = store.events.find(envelope.event_id);
        if (stored == store.events.end() || stored->room_id != envelope.room_id || stored->status != "accepted")
        {
            return;
        }
        auto const now_ms = database::sticky_clock_now_ms(store);
        auto const outcome =
            record_sticky_event_of_pdu(store, stored->json, envelope.event_id, now_ms,
                                       database::StickyEventCaps{runtime.config.server().sticky_events.max_per_sender,
                                                                 runtime.config.server().sticky_events.max_per_room},
                                       now_ms);
        if (!outcome.recorded)
        {
            log_diagnostic("sticky_event.record_failed",
                           {
                               {"room_id",  envelope.room_id,  false},
                               {"event_id", envelope.event_id, false}
            });
        }
        // The sender cap can expire the sender's row in another room: that room's worker snapshot changed (ADR-0862).
        for (auto const& other_room : outcome.other_rooms)
        {
            notify_room_changed(runtime, other_room);
        }
    }

} // namespace

// The body of ingest_pdu_event; the public function below adds what must happen
// after this one has released its locks. File-local, but deliberately `static`
// rather than inside the anonymous namespace above: that would re-indent the
// whole function and bury the real change.
// Signature verification (receipt step 2) is the caller's job, done before
// this function takes any lock because resolving a key may go to the network:
// federation::authorize_federation_pdu() in InboundRequest.cpp on the
// same-process path, and handle_pdu_ingest_request() in WorkerPool.cpp, with
// main's own admitted key-only helper, for a PDU relayed by a federation worker
// (ADR-0071). This function re-checks authorization and content-hash
// integrity.
[[nodiscard]] static auto ingest_pdu_event_locked(HomeserverRuntime& runtime,
                                                  federation::InboundPduEnvelope const& envelope)
    -> federation::PduIngestionResult
{
    auto const room_id = envelope.room_id;
    if (room_id.empty())
    {
        return {federation::PduIngestionStatus::rejected_invalid, "missing room_id"};
    }

    // ADR-0285: a PDU already stored here is answered before anything else runs, so a re-send
    // (a second transaction, or the same PDU twice in one) costs no parsing, no stream
    // ordering and no sync stream ID. This check is the cheap path only: a concurrent
    // ingest of the same event can store it after this look, so it is made again below,
    // under the room stripe, where it is decisive.
    auto stored_version = std::optional<std::string>{};
    {
        auto const guard = RuntimeLock{runtime.mutex};
        if (auto const stored = answer_for_stored_pdu(runtime, envelope); stored.has_value())
        {
            return *stored;
        }
        stored_version = stored_room_version(runtime.database.persistent_store, room_id);
    }

    // F-44, ADR-0370: a room's version is the one its stored create event declares, never the envelope's. The
    // envelope's event ID and signatures were checked under the envelope's version, which is a guess while no create
    // is stored, so one that disagrees proves nothing about the event under the room's real rules.
    if (stored_version.has_value() && !envelope.room_version.empty() && envelope.room_version != *stored_version)
    {
        return {federation::PduIngestionStatus::rejected_invalid, "PDU was verified under another room version"};
    }
    auto const* room_policy = rooms::find_room_version_policy(
        stored_version.value_or(envelope.room_version.empty() ? std::string{"12"} : envelope.room_version));
    if (room_policy == nullptr)
    {
        return {federation::PduIngestionStatus::rejected_invalid, "unknown room version"};
    }

    auto const pdu_parsed = canonicaljson::parse_lossless(envelope.json);
    if (pdu_parsed.error != canonicaljson::ParseError::none)
    {
        return {federation::PduIngestionStatus::rejected_invalid, "invalid PDU JSON"};
    }

    // Spec: server-server-api.md — "Checks performed on receipt of a PDU",
    // step 3 (hash). A content-hash mismatch does NOT reject the event: it
    // is redacted per the room version's redaction algorithm and processing
    // continues with the redacted form, which is what gets stored. event_id,
    // sender, and every key the redaction algorithm preserves survive; only
    // `content` (and a few other non-essential keys) are stripped.
    auto effective_pdu = pdu_parsed.value;
    auto stored_json = envelope.json;
    auto const received_intact = events::verify_pdu_content_hash(effective_pdu);
    if (!received_intact)
    {
        auto redaction = events::redact_event(effective_pdu, *room_policy);
        if (!redaction.error.empty())
        {
            return {federation::PduIngestionStatus::rejected_invalid,
                    "content hash mismatch and event could not be redacted: " + redaction.error};
        }
        effective_pdu = std::move(redaction.event);
        auto const serialized = canonicaljson::serialize_canonical(effective_pdu);
        if (serialized.error != canonicaljson::CanonicalJsonError::none)
        {
            return {federation::PduIngestionStatus::rejected_invalid, "failed to serialize redacted event"};
        }
        stored_json = serialized.output;
    }

    // Spec "Leaving Rooms (Rejecting Invites)" and "Transactions": the server that sent an invite
    // withdraws it with a leave for the invitee, sent to the invitee's server. This server holds nothing
    // of such a room but the invite, so the leave cannot be judged against the room's state and
    // would otherwise wait for history it can never fetch (a server that is not in the room may not
    // read it). The invite's sender's own server is the one party that can withdraw its invite.
    if (auto const rescinded = rescind_invite_from_inviter(runtime, envelope, stored_json); rescinded.has_value())
    {
        return *rescinded;
    }

    // Reserve the sync-surface ID up front under the global mutex. Allocating
    // it writes to the backend, so it must not happen while a room stripe is
    // also held — that would pin the stripe for the whole database write and
    // prevent concurrent progress on unrelated rooms. The stream ordering is
    // reserved later, where the event takes it (ADR-0247).
    auto stream_ordering = std::uint64_t{0U};
    auto sync_stream_id = std::uint64_t{0U};
    {
        auto global_guard = RuntimeLock{runtime.mutex};
        // Admission and allocation are atomic under the runtime mutex. Nothing
        // below (including missing-history fetches) runs for an unsolicited
        // room. The explicit /send_join state bootstrap and verified, requested
        // backfill writers are separate paths, not exceptions derived from PDU
        // content, room IDs, event types or claimed membership.
        if (!room_has_current_local_interest(runtime, room_id) && !concerns_local_member_with_row(runtime, envelope))
        {
            auto const pending = runtime.pending_federated_joins.find(room_id);
            if (pending == runtime.pending_federated_joins.end())
            {
                return {federation::PduIngestionStatus::rejected_invalid, "unsolicited PDU for an uninterested room"};
            }
            auto& queue = pending->second;
            if (std::ranges::any_of(queue.pdus, [&](auto const& pdu) {
                    return pdu.event_id == envelope.event_id;
                }))
            {
                return {federation::PduIngestionStatus::deferred, "PDU already deferred until join commits"};
            }
            auto const max_pdus = static_cast<std::size_t>(runtime.federation.config.pending_join_max_pdus);
            auto const max_bytes = runtime.federation.config.pending_join_max_bytes;
            if (queue.pdus.size() >= max_pdus || queue.json_bytes > max_bytes ||
                envelope.json.size() > max_bytes - queue.json_bytes)
            {
                return {federation::PduIngestionStatus::main_overloaded, "pending join PDU capacity exhausted"};
            }
            // As received, never `stored_json`: any redaction so far followed a guess at the room version, and the
            // drain judges the PDU afresh under the real one (ADR-0370).
            queue.pdus.push_back(envelope);
            queue.json_bytes += envelope.json.size();
            return {federation::PduIngestionStatus::deferred, "PDU deferred until outbound join commits"};
        }
        sync_stream_id = database::allocate_sync_stream_id(runtime.database.persistent_store);
    }

    auto const stripe = std::hash<std::string>{}(room_id) % room_mutex_stripe_count;
    auto stripe_guard = std::unique_lock{runtime.room_stripe_mutexes[stripe]};

    // Lock order: room stripe first, then global runtime mutex. The stripe
    // serializes events for this room across the whole prepare/commit/apply
    // sequence so per-room ordering is preserved. The global mutex protects all
    // in-memory PersistentStore / LocalDatabase vectors; it is released only
    // for the backend commit so independent rooms can commit in parallel.
    auto global_guard = RuntimeLock{runtime.mutex};

    // R03 (ADR-0165): a PDU this server cannot yet place is kept, as it would
    // have been stored (`stored_json`, which is the redacted copy after a
    // content-hash mismatch), and retried by homeserver::retry_deferred_pdus
    // when the history it needs arrives. Called with runtime.mutex held, as at
    // every return below that uses it. If nothing can be kept (no origin to
    // fetch from, or the retained set is full) the status stays
    // missing_prev_state, which /send reports to the sender as an error.
    auto const defer_unresolved = [&](std::string reason) -> federation::PduIngestionResult {
        if (defer_unresolved_pdu(runtime, envelope, stored_json))
        {
            return {federation::PduIngestionStatus::deferred, reason + "; retained for retry"};
        }
        return {federation::PduIngestionStatus::missing_prev_state, std::move(reason)};
    };

    // ADR-0952: nothing of the event was stored, because the database did not commit it. This server's fault, so the
    // PDU is retained and retried. Where not even that can be written the database takes nothing, and the sender is
    // told to send the transaction again. Where the retained PDUs are at their limit (`refused`) the PDU is answered
    // with an error, and its sender does not send it again: to ask for that would let one PDU that this database can
    // never take hold up its server for ever.
    auto const not_committed = [&]() -> federation::PduIngestionResult {
        log_event_not_stored("The database did not commit a received event; event_id=" + envelope.event_id +
                             " room_id=" + room_id);
        switch (retain_pdu(runtime, envelope, stored_json))
        {
        case PduRetention::retained:
            if (runtime.deferred_pdu_retry_wake)
            {
                runtime.deferred_pdu_retry_wake();
            }
            return {federation::PduIngestionStatus::deferred,
                    "event persistence backend rejected transaction; retained for retry"};
        case PduRetention::not_written:
            return {federation::PduIngestionStatus::main_overloaded, "event persistence backend takes no writes"};
        case PduRetention::refused:
            break;
        }
        return {federation::PduIngestionStatus::internal_error, "event persistence backend rejected transaction"};
    };

    // ADR-0583: a prev_event held in another room is a verdict, not a gap, so nothing is fetched or retained
    // for it. Checked before the fetch to save it, and again below with the locks back: the fetch releases
    // both, and it may have stored the event the PDU names.
    auto const refused_foreign_prev = [&]() -> std::optional<federation::PduIngestionResult> {
        auto const foreign =
            database::find_event_in_other_room(runtime.database.persistent_store, room_id, envelope.prev_event_ids);
        if (!foreign.has_value())
        {
            return std::nullopt;
        }
        return federation::PduIngestionResult{federation::PduIngestionStatus::rejected_invalid,
                                              "prev_event " + *foreign + " belongs to another room"};
    };
    if (auto refused = refused_foreign_prev(); refused.has_value())
    {
        return std::move(*refused);
    }

    // The state before this PDU as its server listed it, where a prev_event can never have a state here (ADR-0956).
    auto listed_state_before = std::optional<std::vector<database::PersistentStateGroupStateEntry>>{};

    // ADR-0064 phase C: if this PDU names prev_events or auth_events we do not
    // have, release both locks and fetch the gap from the sending server. A
    // single backfill attempt is made; if references remain unresolvable the PDU
    // is held in missing_prev_state without persisting anything, keeping the
    // transaction valid.
    {
        auto [missing_auth, missing_prev] = collect_missing_pdu_references(runtime.database.persistent_store, envelope);
        if (!missing_auth.empty() || !missing_prev.empty())
        {
            if (envelope.origin.empty())
            {
                return {federation::PduIngestionStatus::missing_prev_state,
                        "missing PDU references and no origin to backfill from"};
            }
            struct ScopedStripeReacquire final
            {
                std::unique_lock<std::mutex>& guard;
                explicit ScopedStripeReacquire(std::unique_lock<std::mutex>& g)
                    : guard{g}
                {
                    g.unlock(); // LOCK_RELEASE: reviewed — RAII helper releases the room stripe lock so backfill can
                                // perform outbound I/O without holding any lock.
                }
                ~ScopedStripeReacquire()
                {
                    guard.lock();
                }
                ScopedStripeReacquire(ScopedStripeReacquire const&) = delete;
                auto operator=(ScopedStripeReacquire const&) -> ScopedStripeReacquire& = delete;
            };
            // ADR-0949: a recovery holds a thread of every pool on its way for as long as the sending server
            // likes, so it needs a permit, and nothing waits for one: without it the PDU is kept and the
            // transaction goes on. Nothing was asked for yet, so the retry job is told to try at once.
            auto permit = PduRecoveryPermit::try_acquire(
                envelope.origin, runtime.config.federation_worker().relay_threads,
                std::chrono::seconds{runtime.federation.config.backfill_timeout_seconds});
            if (!permit.has_value())
            {
                auto kept = defer_unresolved("missing PDU references; no recovery may start now");
                if (kept.status == federation::PduIngestionStatus::deferred && runtime.deferred_pdu_retry_wake)
                {
                    runtime.deferred_pdu_retry_wake();
                }
                return kept;
            }
            // Restore stripe BEFORE global on scope exit, matching the
            // ingestion lock order even when the backfill call throws.
            auto const global_released = RuntimeLockRelease{global_guard};
            auto const stripe_released = ScopedStripeReacquire{stripe_guard};
            auto backfill =
                backfill_missing_pdu_references(runtime, room_id, envelope, *room_policy, permit->deadline());
            // The recovery has ended: its place is free before this thread waits for the locks.
            permit.reset();
            if (backfill.locally_denied)
            {
                return {federation::PduIngestionStatus::main_overloaded, "backfill key-resolution admission deferred"};
            }
            listed_state_before = std::move(backfill.listed_state_before);
        }
    }
    if (auto refused = refused_foreign_prev(); refused.has_value())
    {
        return std::move(*refused);
    }
    {
        auto [missing_auth, missing_prev] = collect_missing_pdu_references(runtime.database.persistent_store, envelope);
        if (!missing_auth.empty() || (!missing_prev.empty() && !listed_state_before.has_value()))
        {
            return defer_unresolved("missing PDU references remain after backfill");
        }
    }

    // ADR-0285: the decisive duplicate check. The room stripe and runtime.mutex are both held
    // here, and nothing between this point and prepare_store_event_with_state releases either
    // (the backfill above did, so a transaction racing this one may have stored the event
    // meanwhile). Every ingest of a room's events runs under that room's stripe and applies its
    // event to the in-memory store before it releases the stripe, so of two racing copies the
    // loser, once it holds the stripe, finds the winner's event here and is answered as handled
    // instead of reaching the store's duplicate guard, which can only report failure.
    if (auto const stored = answer_for_stored_pdu(runtime, envelope); stored.has_value())
    {
        return *stored;
    }
    if (event_is_unfinished(runtime.database.persistent_store, envelope.event_id,
                            state_resolution_limits(runtime.config.security().federation.state_resolution)))
    {
        // ADR-0953: it was judged, and only what follows from that is missing.
        return finish_stored_event(runtime, envelope.event_id)
                   ? federation::PduIngestionResult{federation::PduIngestionStatus::already_stored,
                                                    "event already stored"}
                   : not_committed();
    }
    // Stored, and still to be judged: an outlier its own server delivers now (ADR-0919). A copy that fails its content
    // hash is not a delivery of it.
    auto const is_stored_outlier = runtime.database.persistent_store.events.find(envelope.event_id) !=
                                   runtime.database.persistent_store.events.end();
    if (is_stored_outlier && !received_intact)
    {
        return {federation::PduIngestionStatus::already_stored, "event already stored"};
    }

    auto const third_party_invite_token = [&]() -> std::string {
        auto const* pdu_obj = std::get_if<canonicaljson::Object>(&effective_pdu.storage());
        auto const* content = pdu_obj == nullptr ? nullptr : object_member_as_object(*pdu_obj, "content");
        auto const* third_party_invite =
            content == nullptr ? nullptr : object_member_as_object(*content, "third_party_invite");
        auto const* signed_obj =
            third_party_invite == nullptr ? nullptr : object_member_as_object(*third_party_invite, "signed");
        auto const* token = signed_obj == nullptr ? nullptr : string_member(*signed_obj, "token");
        return token == nullptr ? std::string{} : *token;
    }();

    // ADR-0064 phase B2: three-way receipt outcome, decided in spec order
    // (steps 4, 5, 6) and carried through to storage below. A rejection is
    // NOT an early return — spec "Rejection" requires the event still be
    // stored (so later events that reference it can still be authorised),
    // just never applied to state and never a forward extremity. Soft
    // failure (step 6) likewise stores the event and lets it take part in
    // state resolution; only steps 4 and 5 (auth against auth_events and
    // against the state before the event) reject, and step 5 only on a state
    // this server computed (ADR-0918).
    enum class ReceiptOutcome : std::uint8_t
    {
        accepted,
        rejected,
        soft_failed,
        // StateVerdict::withheld: stored as soft_failed, placed like a rejected event.
        withheld,
    };
    auto outcome = ReceiptOutcome::accepted;
    auto outcome_reason = std::string{};

    // Step 4: "Auth events selection" (which auth_events a PDU may legally
    // name) followed by the auth-rule algorithm against the map those named
    // events build. An auth_event_id this store cannot resolve at all is not
    // a decided rejection — it is the same "awaiting backfill" gap as a
    // missing prev_event, so it takes priority over everything else below.
    auto const selection_check = validate_auth_events_selection(
        runtime.database.persistent_store, room_id, effective_pdu, *room_policy, envelope.event_type, envelope.sender,
        envelope.state_key, third_party_invite_token, envelope.auth_event_ids);
    if (selection_check == AuthEventsSelectionCheck::unresolvable)
    {
        return defer_unresolved("an auth_event this PDU names has no recorded event; awaiting backfill");
    }
    if (selection_check == AuthEventsSelectionCheck::disallowed)
    {
        outcome = ReceiptOutcome::rejected;
        outcome_reason = "auth_events selection is not permitted for this event";
    }
    if (outcome == ReceiptOutcome::accepted && events::join_names_another_user(effective_pdu))
    {
        outcome = ReceiptOutcome::rejected; // ADR-0612
        outcome_reason = "a join must be sent by the user joining";
    }

    if (outcome == ReceiptOutcome::accepted)
    {
        auto auth_events_map = build_auth_event_map_from_entries(
            runtime.database.persistent_store,
            state_entries_from_named_events(runtime.database.persistent_store, envelope.auth_event_ids),
            envelope.sender, envelope.state_key.value_or(std::string{}), envelope.event_type, third_party_invite_token,
            events::join_authorising_user(effective_pdu));
        // v12 (MSC4291): the create event is implicit in the room ID and
        // MUST NOT be listed in auth_events (validate_auth_events_selection
        // rejects a PDU that names it), so it can never come from the named
        // set above. The auth-rule algorithm still needs its content (e.g.
        // the m.federate check), so look it up from the room's own recorded
        // state the same way build_pdu_auth_event_map does for the
        // current-state check below — there is exactly one create event per
        // room, so this cannot be confused with a "selected" entry.
        if (room_policy->create_event_is_room_id &&
            std::holds_alternative<std::nullptr_t>(auth_events_map.create.storage()))
        {
            auth_events_map.create = create_event_json_for_room(runtime.database.persistent_store, room_id);
        }
        auto const auth_events_decision =
            events::authorize_event_against_auth_events(effective_pdu, *room_policy, auth_events_map);
        if (!auth_events_decision.allowed)
        {
            outcome = ReceiptOutcome::rejected;
            outcome_reason = "event auth denied against its own auth_events: " + auth_events_decision.reason;
        }
    }

    // ADR-0064 phase B1: the state immediately before this PDU is the
    // resolution of its prev_events' own after-states. A prev_event with no
    // recorded state group means we cannot determine that state without
    // guessing (which would reintroduce delivery-order dependence) or a gap
    // a later phase must backfill — either way this PDU is not stored, but
    // the transaction it arrived in must still succeed (see
    // PduIngestionStatus::missing_prev_state). This applies regardless of
    // `outcome` above: a rejected event's after-state is still defined as
    // "the state before it", so that state must still be resolvable.
    //
    // A list is one server's word, so what rests on it is marked, and an event it denies is not rejected for that
    // (ADR-0917, ADR-0918). It adds to the states of the prev_events that have one and never replaces them: this event
    // takes the place of the extremities it cites, so what the list lacks of them would be lost (ADR-0956).
    auto const resolution_limits = state_resolution_limits(runtime.config.security().federation.state_resolution);
    auto state_before =
        listed_state_before.has_value()
            ? compute_state_before_with_list(runtime.database.persistent_store, room_id, *room_policy,
                                             envelope.prev_event_ids, *listed_state_before, resolution_limits)
            : compute_state_before(runtime.database.persistent_store, room_id, *room_policy, envelope.prev_event_ids,
                                   resolution_limits);
    if (!state_before.ok)
    {
        return defer_unresolved("no recorded state group for a prev_event; awaiting backfill");
    }

    // Step 5: auth against the state immediately before the event. Step 6: auth
    // against the room's current (resolved) state. Spec: "Soft failure" — a
    // failure of step 6 does not reject the event.
    if (outcome == ReceiptOutcome::accepted)
    {
        auto judgement = judge_on_room_state(runtime.database.persistent_store, room_id, *room_policy, effective_pdu,
                                             envelope, third_party_invite_token, state_before);
        switch (judgement.verdict)
        {
        case StateVerdict::accepted:
            break;
        case StateVerdict::rejected:
            outcome = ReceiptOutcome::rejected;
            break;
        case StateVerdict::soft_failed:
            outcome = ReceiptOutcome::soft_failed;
            break;
        case StateVerdict::withheld:
            outcome = ReceiptOutcome::withheld;
            break;
        }
        outcome_reason = std::move(judgement.reason);
    }

    // F-49, ADR-0374, ADR-0602: an accepted event that would take the room past the most forward extremities
    // that can be resolved, or its sender's server past its share of them, is stored, delivered and placed by
    // its own prev_events as usual, but it is not made a tip. A server is charged only for its own events, so
    // a ban or a demotion from an honest server reaches resolution whatever another server's forks.
    auto const becomes_forward_extremity =
        outcome == ReceiptOutcome::accepted &&
        event_may_become_forward_extremity(
            runtime.database.persistent_store, room_id, envelope.sender, envelope.prev_event_ids,
            envelope.state_key.has_value(),
            state_resolution_limits(runtime.config.security().federation.state_resolution)) &&
        !(is_stored_outlier &&
          room_builds_on(runtime.database.persistent_store, room_id, envelope.event_id, envelope.depth));

    // The naive immediate current_state write (see recompute_current_state's
    // doc comment on why this is safe: it is always reconciled against the
    // forward-extremity resolution right below) only ever applies to an
    // accepted event. A rejected event must never update state at all; a
    // soft-failed one only enters current_state if resolution later admits
    // it via recompute_current_state, never through this shortcut. Neither does an accepted event
    // that is not a tip (ADR-0602): no tip holds its state, so nothing would reconcile the row.
    auto state = std::optional<database::PersistentStateEvent>{};
    if (envelope.state_key.has_value() && becomes_forward_extremity)
    {
        state = database::PersistentStateEvent{room_id, envelope.event_type, *envelope.state_key, envelope.event_id};
    }

    // ADR-0247: the ordering is reserved here, with runtime.mutex held, and is
    // pending until the event is applied below. Reserved up front, it stayed
    // pending across missing-history fetches, and a sync in that window named a
    // position past an event the client then never received. The watermark write
    // in allocate_stream_ordering now happens with the room stripe held, as the
    // event's own commit does.
    stream_ordering = allocate_stream_ordering(runtime.database);
    auto pending_ordering = std::optional<PublishedStreamOrdering>{std::in_place, runtime, stream_ordering};

    // Spec "Soft failure": a soft-failed event is stored and takes part in state resolution; read paths withhold it by
    // status, as they do a rejected one.
    auto const status = outcome == ReceiptOutcome::rejected   ? std::string_view{"rejected"}
                        : outcome == ReceiptOutcome::accepted ? std::string_view{"accepted"}
                                                              : std::string_view{"soft_failed"};

    auto event = database::PersistentEvent{};
    event.event_id = envelope.event_id;
    event.room_id = room_id;
    event.sender_user_id = envelope.sender;
    event.json = stored_json;
    event.depth = envelope.depth;
    event.stream_ordering = stream_ordering;
    event.prev_event_ids = envelope.prev_event_ids;
    event.auth_event_ids = envelope.auth_event_ids;
    event.signatures = envelope.signatures;
    event.status = status;

    // Membership bookkeeping (the runtime's live-member cache and
    // store.memberships) mirrors current_state, so it only runs for an
    // event that was actually accepted: a soft-failed or rejected
    // membership change must not flip the live cache directly. A
    // soft-failed one only takes effect through recompute_current_state
    // below, if resolution later admits it (and the membership table follows
    // at the next startup's reconciliation). DB-4: an accepted one's row and
    // invite change commit in the event's own transaction, so a ban is never
    // durable while the row still says join.
    auto membership = std::string{};
    if (becomes_forward_extremity && !is_stored_outlier && envelope.event_type == "m.room.member" &&
        envelope.state_key.has_value())
    {
        auto const* mem_obj = std::get_if<canonicaljson::Object>(&effective_pdu.storage());
        auto const* membership_str = mem_obj != nullptr ? content_membership(*mem_obj) : nullptr;
        if (membership_str != nullptr)
        {
            membership = *membership_str;
        }
    }
    auto projection = std::optional<database::MembershipProjection>{};
    if (!membership.empty())
    {
        projection = database::MembershipProjection{*envelope.state_key, membership, stream_ordering, std::nullopt};
    }

    if (is_stored_outlier && !complete_stored_copy(runtime.database.persistent_store, envelope.event_id, stored_json))
    {
        return not_committed();
    }

    // ADR-0952: the event, or the verdict on a stored outlier, is one transaction with its after-state group, its
    // place among the forward extremities (only for an accepted event — a rejected or soft-failed one is stored and
    // mapped to a state group but never becomes an extremity) and what the resolution over them changes in current
    // state. A stop or a failed commit leaves nothing of it, so an accepted event is never without its effect.
    //
    // Spec "Rejection": a rejected event's state is "calculated as normal,
    // except not updating with the rejected event" — so its after-state is
    // state_before, unchanged, even if it is itself a state event. Spec
    // "Soft failure": a soft-failed event "participate[s] in state
    // resolution as normal", so its after-state is the normally-computed
    // compute_state_after result, same as an accepted event.
    auto received = ReceivedEvent{};
    received.event = std::move(event);
    received.state = std::move(state);
    received.membership = std::move(projection);
    received.state_after =
        outcome == ReceiptOutcome::rejected || outcome == ReceiptOutcome::withheld
            ? state_before.state
            : compute_state_after(state_before.state, envelope.event_id, envelope.event_type, envelope.state_key);
    received.state_before = std::move(state_before);
    received.becomes_extremity = becomes_forward_extremity;
    received.recomputes_current_state = true;
    auto stored = store_received_event(
        runtime.database.persistent_store, *room_policy, std::move(received),
        state_resolution_limits(runtime.config.security().federation.state_resolution), stream_ordering,
        [&](std::vector<database::PreparedStatement> const& statements, bool writes_shared_rows) {
            // Invariant (ADR-0696): what memory holds after this commit equals what the commit wrote, for every row
            // it touched. A shared row, such as one of current_state or a membership, is also written by local sends,
            // which take runtime.mutex but no room stripe; with runtime.mutex released, one could prepare that row
            // from the old memory, commit after this, and apply before it, leaving memory and the database apart. So
            // a commit that writes such a row keeps runtime.mutex, as a local send's commit does. Any other commit
            // writes only this event's own rows and releases only the global mutex, so independent rooms commit
            // concurrently (each still holds its own stripe); the scope re-acquires on the way out, as does a throw
            // from the backend.
            if (writes_shared_rows)
            {
                return database::commit_persistent_transaction(runtime.database.persistent_store, statements);
            }
            auto const released = RuntimeLockRelease{global_guard};
            return database::commit_persistent_transaction(runtime.database.persistent_store, statements);
        });
    if (stored.outcome == ReceivedEventOutcome::refused)
    {
        return {federation::PduIngestionStatus::internal_error, "event persistence pre-check failed"};
    }
    if (!stored)
    {
        return not_committed();
    }
    pending_ordering.reset();
    auto const recomputed_memberships = std::move(stored.membership_changes);

    auto result = federation::PduIngestionResult{};
    result.status = outcome == ReceiptOutcome::rejected   ? federation::PduIngestionStatus::rejected_auth
                    : outcome == ReceiptOutcome::accepted ? federation::PduIngestionStatus::accepted
                                                          : federation::PduIngestionStatus::soft_failed;
    result.reason = outcome_reason;
    result.accepted_stream_ordering = stream_ordering;
    result.accepted_sync_stream_id = sync_stream_id;

    if (outcome == ReceiptOutcome::accepted)
    {
        record_sticky_event_of_accepted_pdu(runtime, envelope);
    }

    // The live roster follows the membership committed with the event above.
    if (!membership.empty())
    {
        auto const room_it = std::ranges::find_if(runtime.database.rooms, [&](LocalRoom const& r) {
            return r.room_id == room_id;
        });
        if (room_it != runtime.database.rooms.end())
        {
            // The roster and the device-list changes this membership causes (a remote user's
            // join or leave is `changed` or `left` for the local members).
            auto const server_already_in_room = joiner_server_already_in_room(runtime, room_id, *envelope.state_key);
            if (!apply_membership_to_roster(runtime, room_id, *envelope.state_key, membership))
            {
                LOG_WARNING("Device-list change persistence failed after PDU was processed; event_id=" +
                            envelope.event_id + " room_id=" + room_id);
            }
            if (membership == "join")
            {
                broadcast_local_device_lists_to_remote_joiner(runtime, room_id, *envelope.state_key,
                                                              server_already_in_room);
            }
            // Those device-list rows took stream ids after the one allocated above, and a long-poll
            // is woken only by a stream id past its own.
            result.accepted_sync_stream_id =
                std::max(result.accepted_sync_stream_id, runtime.database.persistent_store.next_sync_stream_id);
        }
    }
    if (!recomputed_memberships.empty())
    {
        apply_recomputed_memberships(runtime, room_id, recomputed_memberships);
        result.accepted_sync_stream_id =
            std::max(result.accepted_sync_stream_id, runtime.database.persistent_store.next_sync_stream_id);
    }

    return result;
}

auto room_operation_response(OperationResult const& result) -> LocalHttpResponse
{
    return response_from_room_operation(result);
}

auto pdu_event_already_stored(HomeserverRuntime& runtime, std::string_view room_id, std::string_view event_id,
                              std::string_view origin) -> bool
{
    auto const guard = RuntimeLock{runtime.mutex};
    return stored_copy_of(runtime.database.persistent_store, room_id, event_id) == StoredCopy::in_room &&
           !awaits_its_own_delivery(runtime, room_id, event_id, origin) &&
           !event_is_unfinished(runtime.database.persistent_store, event_id,
                                state_resolution_limits(runtime.config.security().federation.state_resolution));
}

auto ingest_pdu_event(HomeserverRuntime& runtime, federation::InboundPduEnvelope const& envelope)
    -> federation::PduIngestionResult
{
    // ADR-0848: ingestion takes the room stripe and then runtime.mutex, and with the stripe held it releases
    // runtime.mutex and takes it again (the missing-history fetch, the commit of an event that writes no shared row).
    // A caller holding runtime.mutex would take the stripe under it, the reverse order: against an ingest of the same
    // room waiting to take runtime.mutex back, each thread waits for the other's lock. Refused rather than repaired by
    // releasing the caller's lock here, which would invalidate whatever the caller read under it.
    if (runtime.mutex.held_by_current_thread())
    {
        LOG_ERROR("PDU ingestion refused: the caller holds runtime.mutex; event_id=" + envelope.event_id);
        return {federation::PduIngestionStatus::internal_error, "PDU ingestion called with runtime.mutex held"};
    }
    auto result = federation::PduIngestionResult{};
    try
    {
        result = ingest_pdu_event_locked(runtime, envelope);
    }
    catch (std::overflow_error const&)
    {
        // The sync stream counter is at its ceiling (ADR-0315). Answer, so that a worker relaying this
        // PDU is told at once rather than waiting out its IPC timeout.
        LOG_WARNING("PDU refused: the sync stream counter is at its ceiling; event_id=" + envelope.event_id);
        return {federation::PduIngestionStatus::internal_error, "sync stream counter exhausted"};
    }
    // R03: every status below stored the event, so a retained PDU that names it
    // may now be placeable. ingest_pdu_event_locked has returned, so its room
    // stripe and runtime lock are released: waking the retry job here holds no
    // lock the job needs.
    if (result.status == federation::PduIngestionStatus::accepted ||
        result.status == federation::PduIngestionStatus::soft_failed ||
        result.status == federation::PduIngestionStatus::rejected_auth)
    {
        wake_deferred_pdus_waiting_for(runtime, envelope.room_id, envelope.event_id);
    }
    return result;
}

auto apply_runtime_membership(LocalDatabase& database, std::string_view room_id, std::string_view user_id,
                              std::string_view membership) -> void
{
    auto* const room = find_local_room(database, room_id);
    if (room == nullptr)
    {
        return;
    }
    if (membership == "join")
    {
        std::ignore = room->members.add(std::string{user_id});
    }
    else if (membership == "leave" || membership == "ban")
    {
        std::ignore = room->members.remove(user_id);
    }
}

auto effective_client_ip(LocalHttpRequest const& request, std::vector<std::string> const& trusted_proxies)
    -> std::string
{
    auto const& raw = request.remote_addr;
    if (raw.empty())
    {
        // Test paths that skip the transport layer. "unknown" rather than "" so
        // every such caller shares one bucket instead of bypassing the limit.
        return "unknown";
    }
    auto const is_trusted = [&trusted_proxies](std::string_view address) {
        return std::ranges::find(trusted_proxies, address) != trusted_proxies.end();
    };
    if (!is_trusted(raw))
    {
        return raw;
    }

    // Every X-Forwarded-For line, in order, forms one comma-separated list
    // (RFC 9110 §5.3). Header names compare case-insensitively.
    auto entries = std::vector<std::string_view>{};
    for (auto const& header : request.headers)
    {
        auto lower = header.name;
        std::ranges::transform(lower, lower.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        if (lower != "x-forwarded-for")
        {
            continue;
        }
        auto remaining = std::string_view{header.value};
        while (true)
        {
            auto const comma = remaining.find(',');
            auto entry = remaining.substr(0U, comma);
            while (!entry.empty() && (entry.front() == ' ' || entry.front() == '\t'))
            {
                entry.remove_prefix(1U);
            }
            while (!entry.empty() && (entry.back() == ' ' || entry.back() == '\t'))
            {
                entry.remove_suffix(1U);
            }
            entries.push_back(entry);
            if (comma == std::string_view::npos)
            {
                break;
            }
            remaining.remove_prefix(comma + 1U);
        }
    }

    // 0.12.13 audit item 4 (decided by the user on 2026-09-27): each proxy
    // appends the address it received the request from, so only the entries
    // written by trusted proxies can be believed. Walk from the right past
    // trusted proxies; the first entry that is not one is the client. The
    // leftmost entries are whatever the client itself sent and never choose
    // the key. A trusted proxy is trusted to report an address, not an
    // arbitrary string: a malformed entry at that position falls back to the
    // direct peer, so spoofed values cannot mint fresh rate-limit buckets.
    for (auto it = entries.rbegin(); it != entries.rend(); ++it)
    {
        if (is_trusted(*it))
        {
            continue;
        }
        return federation::ip_address_is_valid(*it) ? std::string{*it} : raw;
    }
    // Every entry is a trusted proxy: the leftmost one originated the request.
    if (!entries.empty() && federation::ip_address_is_valid(entries.front()))
    {
        return std::string{entries.front()};
    }
    return raw;
}

auto rate_limit_client_key(LocalHttpRequest const& request, config::ServerConfig const& server) -> std::string
{
    return http::client_address_key(effective_client_ip(request, server.trusted_proxies),
                                    server.http.ipv6_client_prefix_length);
}

auto wire_federation_callbacks(HomeserverRuntime& runtime) -> void
{
    wire_federation_callbacks_impl(runtime);
}

[[nodiscard]] auto handle_local_http_request(HomeserverRuntime& runtime, LocalHttpRequest const& request)
    -> LocalHttpResponse
{
    auto guard = RuntimeLock{runtime.mutex};
    // Publish the guard so a blocking network call further down the stack —
    // notably a remote media fetch — can release it for the duration. See
    // RuntimeLockRelease in RuntimeLockRelease.hpp.
    auto const lock_scope = RequestLockScope{guard};
    auto const encoded_path = std::string_view{request.target}.substr(0U, request.target.find('?'));
    if (core::path_component_contains_nul(encoded_path))
    {
        auto refused = response(400U, "request path must not contain NUL");
        refused.errcode = "M_INVALID_PARAM";
        return refused;
    }
    // The client dispatcher's rule (ADR-0913): text no JSON can carry is refused before a handler decodes it.
    if (!core::utf8_is_valid(core::percent_decode_path_component(encoded_path)))
    {
        auto refused = response(400U, "request path must be valid UTF-8");
        refused.errcode = "M_INVALID_PARAM";
        return refused;
    }
    auto const correlation = observability::make_correlation_context(runtime.next_request_sequence++);
    [[maybe_unused]] auto const correlation_scope = observability::CorrelationScope{correlation};
    log_diagnostic("request.received",
                   {
                       {"method",           request.method,                                       false},
                       {"target",           observability::sanitized_http_target(request.target), false},
                       {"body_bytes",       std::to_string(request.body.size()),                  false},
                       {"has_access_token", request.access_token.empty() ? "false" : "true",      false}
    });
    if (!runtime.started)
    {
        log_diagnostic("request.rejected", {
                                               {"method", request.method,                                       false},
                                               {"target", observability::sanitized_http_target(request.target), false},
                                               {"status", "503",                                                false},
                                               {"reason", "runtime not started",                                false}
        });
        return response(503U, "runtime not started");
    }
    // A route is the path: the query string is part of `request.target` and is read by the handlers that
    // take parameters (ADR-0420).
    auto const request_path = std::string_view{request.target}.substr(0U, request.target.find('?'));
    // The operator routes are the table in observability::admin_routes() (ADR-0504): a route is served by
    // asking the table what the request is, never by comparing a path here.
    auto const admin_route = observability::match_admin_route(request.method, request_path);
    auto const is_admin_operation = [&admin_route](observability::AdminOperation operation) {
        return admin_route.matched && admin_route.route.operation == operation;
    };
    if (is_admin_operation(observability::AdminOperation::health))
    {
        if (auto const denied = scrape_auth_denied(runtime, request.access_token, correlation); denied.has_value())
        {
            return *denied;
        }
        return response(200U, admin_health_summary(runtime),
                        observability_headers(correlation, "text/plain; charset=utf-8"));
    }
    if (is_admin_operation(observability::AdminOperation::media_metrics))
    {
        if (auto const denied = scrape_auth_denied(runtime, request.access_token, correlation); denied.has_value())
        {
            return *denied;
        }
        return response(200U, media_metrics_summary(runtime),
                        observability_headers(correlation, "text/plain; charset=utf-8"));
    }
    if (is_admin_operation(observability::AdminOperation::metrics))
    {
        if (auto const denied = scrape_auth_denied(runtime, request.access_token, correlation); denied.has_value())
        {
            return *denied;
        }
        return response(200U, admin_metrics_summary(runtime),
                        observability_headers(correlation, "text/plain; version=0.0.4; charset=utf-8"));
    }
    // POST /_merovingian/admin/mfa (G3, ADR-0887): the TOTP step-up. It judges the token itself
    // (`require_admin_identity`), since its purpose is to give a token the step-up `require_admin` asks for.
    if (is_admin_operation(observability::AdminOperation::mfa_step_up))
    {
        auto const result = step_up_admin_session(runtime, request.access_token, request.body);
        auto headers = observability_headers(correlation, result.ok ? "application/json" : "text/plain; charset=utf-8");
        if (result.retry_after_ms > 0U)
        {
            headers.emplace_back("Retry-After", std::to_string((result.retry_after_ms + 999U) / 1000U));
        }
        return response(result.status, result.ok ? result.value : result.reason, std::move(headers));
    }
    // The path alone is compared (F-73): `/_merovingian/admin/audit-anything` once matched this prefix too,
    // so a path the rate limiter files under the fallback counter was served as the audit view.
    if (is_admin_operation(observability::AdminOperation::audit_query))
    {
        if (auto const denied = admin_auth_denied(runtime, request.access_token, correlation); denied.has_value())
        {
            return *denied;
        }
        // Query string filter for the audit summary (0.5.0). The
        // endpoint accepts `?category=`, `?event_type=` to narrow
        // the result set. Malformed `category=` values return 400;
        // unknown `event_type=` values are treated as a no-match
        // filter and the response is empty (still 200).
        auto const target = std::string_view{request.target};
        auto const query_start = target.find('?');
        auto category_filter = std::optional<observability::AuditCategory>{};
        auto event_type_filter = std::optional<std::string_view>{};
        if (query_start != std::string_view::npos)
        {
            auto const query = target.substr(query_start + 1U);
            for (auto const& kv : parse_audit_query_string(query))
            {
                if (kv.first == "category")
                {
                    auto const parsed = observability::audit_category_from_name(kv.second);
                    if (!parsed.has_value())
                    {
                        return response(400U, std::string{"unknown audit category: "} + std::string{kv.second},
                                        observability_headers(correlation, "text/plain; charset=utf-8"));
                    }
                    category_filter = *parsed;
                }
                else if (kv.first == "event_type")
                {
                    event_type_filter = kv.second;
                }
            }
        }
        // The admin auth gate at the top of this block already returned 401/403
        // for non-admin callers, so reaching here means the caller is an admin.
        // F-62 (ADR-0416): the view is a JSON object, not the text line it once was.
        return response(200U, admin_audit_summary(runtime, category_filter, event_type_filter),
                        observability_headers(correlation, "application/json"));
    }
    // GET and POST /_merovingian/admin/accounts/{userId} and POST /_merovingian/admin/review/{targetType}/{targetId}
    // (G5, ADR-0504). Authentication first, so a caller who is not an administrator learns nothing about
    // whether the account exists; the handlers run here under runtime.mutex and make no network call.
    if (is_admin_operation(observability::AdminOperation::account_summary) ||
        is_admin_operation(observability::AdminOperation::account_action) ||
        is_admin_operation(observability::AdminOperation::review_action))
    {
        auto const admin = require_admin(runtime, request.access_token);
        if (!admin.user_id.has_value())
        {
            return *admin_auth_denied(runtime, request.access_token, correlation);
        }
        auto constexpr accounts_prefix = std::string_view{"/_merovingian/admin/accounts/"};
        auto constexpr review_prefix = std::string_view{"/_merovingian/admin/review/"};
        auto const reply = is_admin_operation(observability::AdminOperation::review_action)
                               ? operator_review_request(runtime, *admin.user_id,
                                                         request_path.substr(review_prefix.size()), request.body)
                               : operator_account_request(runtime, *admin.user_id, request.method,
                                                          request_path.substr(accounts_prefix.size()), request.body);
        return response(
            reply.status, reply.body,
            observability_headers(correlation, reply.json ? "application/json" : "text/plain; charset=utf-8"));
    }
    // GET and POST /_merovingian/admin/registration_tokens and DELETE /_merovingian/admin/registration_tokens/{tokenId}
    // (ADR-0886). Authentication first, so a caller who is not an administrator learns nothing about which tokens
    // exist; the handlers run here under runtime.mutex and make no network call.
    if (is_admin_operation(observability::AdminOperation::registration_token_list) ||
        is_admin_operation(observability::AdminOperation::registration_token_mint) ||
        is_admin_operation(observability::AdminOperation::registration_token_revoke))
    {
        auto const admin_id = require_admin(runtime, request.access_token).user_id;
        if (!admin_id.has_value())
        {
            if (auto const denied = admin_auth_denied(runtime, request.access_token, correlation); denied.has_value())
            {
                return *denied;
            }
            // Not reached: admin_auth_denied judges the same token as require_admin. Refuse all the same.
            return response(403U, "admin privileges required",
                            observability_headers(correlation, "text/plain; charset=utf-8"));
        }
        auto constexpr tokens_prefix = std::string_view{"/_merovingian/admin/registration_tokens/"};
        auto const reply = [&]() {
            if (is_admin_operation(observability::AdminOperation::registration_token_revoke))
            {
                return operator_registration_token_revoke(runtime, *admin_id,
                                                          request_path.substr(tokens_prefix.size()));
            }
            if (is_admin_operation(observability::AdminOperation::registration_token_mint))
            {
                return operator_registration_token_mint(runtime, *admin_id, request.body);
            }
            return operator_registration_token_list(runtime);
        }();
        // The mint answer is the only place a token appears: no cache may keep it, or any other answer here.
        auto headers =
            observability_headers(correlation, reply.json ? "application/json" : "text/plain; charset=utf-8");
        headers.emplace_back("Cache-Control", "no-store");
        return response(reply.status, reply.body, std::move(headers));
    }
    if (request.method == "GET" && request.target.substr(0U, request.target.find('?')) == "/_matrix/key/v2/server")
    {
        return response_from_operation(publish_server_signing_keys(runtime));
    }
    if (request.method == "GET" &&
        request.target.substr(0U, request.target.find('?')) == "/_matrix/federation/v1/openid/userinfo")
    {
        return federation_openid_userinfo_response(runtime, request);
    }
    if (starts_with(request.target, "/_matrix/federation/"))
    {
        auto signed_request = parse_signed_federation_request(request, runtime.config.server());
        if (!signed_request.has_value())
        {
            log_diagnostic("federation.auth.rejected",
                           {
                               {"method", request.method,                                       false},
                               {"target", observability::sanitized_http_target(request.target), false},
                               {"status", "502",                                                false},
                               {"reason", "malformed federation authorization",                 false}
            });
            // 502 rather than 401: Synapse propagates 401 from federation
            // responses to the client, triggering an automatic logout. Returning
            // 502 signals a server-side failure instead.
            return response(502U, "malformed federation authorization");
        }
        // Security: never trust the destination claimed in the (client-supplied)
        // auth token. Pin it to this server's own name — exactly as the production
        // handle_federation_http_request path does — so a request a remote signed
        // for a different server cannot be relayed or replayed here. now_ts and the
        // canonical-verification flag remain caller-supplied because this router is
        // dispatched only in HttpDispatchMode::local_router (the in-process test
        // harness, never wired by main.cpp), where tests must drive expiry and
        // canonical-JSON verification paths.
        signed_request->destination = runtime.config.server().server_name;
        auto const federation_response = [&]() -> federation::FederationResponse {
            auto const local_rule = find_policy_rule(runtime, "federation", signed_request->origin);
            auto const held_for_review = local_rule.has_value() && local_rule->action == "quarantine";
            auto const blocked_by_local_policy =
                local_rule.has_value() && local_rule->action != "allow" && local_rule->action != "quarantine";
            auto const decision = trust_safety::evaluate_federation_policy(
                {signed_request->origin, held_for_review, blocked_by_local_policy,
                 resolve_policy_server_hook(runtime, trust_safety::PolicySurface::federation, signed_request->origin)});
            if (!decision.allowed)
            {
                return {403U,
                        decision.reason.public_summary.empty() ? decision.reason.code : decision.reason.public_summary};
            }
            // As on the production path (handle_federation_http_request), the federation core runs without
            // runtime.mutex: its providers take the lock themselves, and its PDU sink, ingest_pdu_event, refuses a
            // caller that holds it (ADR-0848). Nothing read under the lock above is used after the call.
            auto const released = RuntimeLockRelease{guard};
            auto const recovery_scope =
                PduRecoveryScope{PduRecoveryScope::Work::inbound_request, pdu_recovery_deadline(runtime)};
            return federation::handle_inbound_federation_request(runtime.federation, *signed_request);
        }();
        log_diagnostic("federation.dispatched",
                       {
                           {"method", request.method,                                       false},
                           {"target", observability::sanitized_http_target(request.target), false},
                           {"origin", signed_request->origin,                               false},
                           {"status", std::to_string(federation_response.status),           false}
        });
        auto response_headers = std::vector<std::pair<std::string, std::string>>{};
        if (!federation_response.content_type.empty())
        {
            response_headers.emplace_back("Content-Type", federation_response.content_type);
        }
        return response(federation_response.status, federation_response.body, std::move(response_headers));
    }
    if (request.method == "POST" && request_path == "/_matrix/client/v3/register")
    {
        if (auto const fields = split_pipe_3(request.body); fields.has_value())
        {
            return response_from_operation(register_local_user(runtime, (*fields)[0], (*fields)[1], (*fields)[2]),
                                           200U);
        }
        auto const fields = split_pipe_2(request.body);
        return fields.has_value()
                   ? response_from_operation(register_local_user(runtime, (*fields)[0], (*fields)[1]), 200U)
                   : response(400U, "registration body must be localpart|password[|token]");
    }
    if (request.method == "POST" && request_path == "/_matrix/client/v3/login")
    {
        auto const fields = split_pipe_3(request.body);
        return fields.has_value()
                   ? response_from_operation(login_local_user(runtime, (*fields)[0], (*fields)[1], (*fields)[2], false,
                                                              rate_limit_client_key(request, runtime.config.server())),
                                             200U)
                   : response(400U, "login body must be user_id|password|device_id");
    }
    if (request.method == "POST" && request_path == "/_matrix/client/v3/logout")
    {
        auto result = logout_local_user(runtime, request.access_token);
        return result.ok ? response(200U, "logged out") : response(401U, result.reason);
    }
    if (request.method == "POST" && request_path == "/_matrix/media/v3/upload")
    {
        auto const fields = split_pipe_4(request.body);
        if (!fields.has_value())
        {
            return response(400U, "upload body must be declared_mime|sniffed_mime|scanner_clean|bytes");
        }
        auto const scanner_clean = parse_bool_flag((*fields)[2]);
        if (!scanner_clean.has_value())
        {
            return response(400U, "scanner_clean must be clean or dirty");
        }
        auto const result =
            upload_local_media(runtime, request.access_token, (*fields)[0], (*fields)[1], *scanner_clean, (*fields)[3],
                               upload_filename_from_target(request.target));
        return response_from_media_operation(result);
    }
    // ADR-0212: POST /_matrix/media/v1/create reserves an mxc:// URI.
    if (request.method == "POST" && request_path == "/_matrix/media/v1/create")
    {
        return response_from_media_operation(create_pending_media_upload(runtime, request.access_token));
    }
    // ADR-0212: PUT /_matrix/media/v3/upload/{mediaId}[?filename=] fills a
    // reserved mxc:// URI. The client API has already checked the server name.
    auto constexpr reserved_upload_prefix = std::string_view{"/_matrix/media/v3/upload/"};
    if (request.method == "PUT" && starts_with(request.target, reserved_upload_prefix))
    {
        auto const suffix = path_suffix(request.target, reserved_upload_prefix);
        auto const media_id = suffix.substr(0U, suffix.find('?'));
        auto const fields = split_pipe_4(request.body);
        if (media_id.empty() || !fields.has_value())
        {
            return response(400U, "upload body must be declared_mime|sniffed_mime|scanner_clean|bytes");
        }
        auto const scanner_clean = parse_bool_flag((*fields)[2]);
        if (!scanner_clean.has_value())
        {
            return response(400U, "scanner_clean must be clean or dirty");
        }
        auto const result =
            upload_pending_media(runtime, request.access_token, media_id, (*fields)[0], (*fields)[1], *scanner_clean,
                                 (*fields)[3], upload_filename_from_target(request.target));
        return response_from_media_operation(result);
    }
    auto constexpr download_prefix = std::string_view{"/_matrix/media/v3/download/"};
    if (request.method == "GET" && starts_with(request.target, download_prefix))
    {
        auto const parts = local_media_download_parts_with_name(path_suffix(request.target, download_prefix));
        if (!parts.has_value())
        {
            return response(404U, "route not found");
        }
        auto const result =
            download_local_media(runtime, (*parts)[0], (*parts)[1], true, thumbnail_request_context(request, runtime));
        return response_from_media_operation(result);
    }
    auto constexpr thumbnail_prefix = std::string_view{"/_matrix/media/v3/thumbnail/"};
    if (request.method == "GET" && starts_with(request.target, thumbnail_prefix))
    {
        auto const parts = local_media_download_parts(path_suffix(request.target, thumbnail_prefix));
        if (!parts.has_value())
        {
            return response(404U, "route not found");
        }
        auto const params = parse_thumbnail_params(request.target);
        auto const result =
            download_local_media_thumbnail(runtime, (*parts)[0], (*parts)[1], params.width, params.height,
                                           params.method, true, thumbnail_request_context(request, runtime));
        return response_from_media_operation(result);
    }
    auto constexpr v1_thumbnail_prefix = std::string_view{"/_matrix/client/v1/media/thumbnail/"};
    if (request.method == "GET" && starts_with(request.target, v1_thumbnail_prefix))
    {
        auto const parts = local_media_download_parts(path_suffix(request.target, v1_thumbnail_prefix));
        if (!parts.has_value())
        {
            return response(404U, "route not found");
        }
        auto const params = parse_thumbnail_params(request.target);
        auto const result =
            download_local_media_thumbnail(runtime, (*parts)[0], (*parts)[1], params.width, params.height,
                                           params.method, false, thumbnail_request_context(request, runtime));
        return response_from_media_operation(result);
    }
    auto constexpr v1_download_prefix = std::string_view{"/_matrix/client/v1/media/download/"};
    if (request.method == "GET" && starts_with(request.target, v1_download_prefix))
    {
        auto const parts = local_media_download_parts_with_name(path_suffix(request.target, v1_download_prefix));
        if (!parts.has_value())
        {
            return response(404U, "route not found");
        }
        auto const result =
            download_local_media(runtime, (*parts)[0], (*parts)[1], false, thumbnail_request_context(request, runtime));
        return response_from_media_operation(result);
    }
    auto constexpr quarantine_prefix = std::string_view{"/_merovingian/admin/media/quarantine/"};
    if (is_admin_operation(observability::AdminOperation::media_quarantine))
    {
        auto const media_id = admin_media_id_from_suffix(path_suffix(request.target, quarantine_prefix));
        if (!media_id.has_value())
        {
            return response(400U, "invalid media id");
        }
        auto const result = admin_quarantine_local_media(runtime, request.access_token, *media_id, request.body);
        return response_from_media_operation(result);
    }
    auto constexpr release_prefix = std::string_view{"/_merovingian/admin/media/release/"};
    if (is_admin_operation(observability::AdminOperation::media_release))
    {
        auto const media_id = admin_media_id_from_suffix(path_suffix(request.target, release_prefix));
        if (!media_id.has_value())
        {
            return response(400U, "invalid media id");
        }
        auto const result = admin_release_local_media(runtime, request.access_token, *media_id);
        return response_from_media_operation(result);
    }
    auto constexpr remove_prefix = std::string_view{"/_merovingian/admin/media/remove/"};
    if (is_admin_operation(observability::AdminOperation::media_remove))
    {
        auto const media_id = admin_media_id_from_suffix(path_suffix(request.target, remove_prefix));
        if (!media_id.has_value())
        {
            return response(400U, "invalid media id");
        }
        auto const result = admin_remove_local_media(runtime, request.access_token, *media_id, request.body);
        return response_from_media_operation(result);
    }
    if (request.method == "POST" && request_path == "/_matrix/client/v3/createRoom")
    {
        // create_room self-locks (see RoomService.cpp); release this
        // handler's own guard first so it is not double-locked, matching the
        // join_room delegation just above and the equivalent ClientServerRuntime.cpp
        // call sites.
        auto const result = [&] {
            auto const released = RuntimeLockRelease{guard};
            return create_room(runtime, request.access_token);
        }();
        return response_from_room_operation(result);
    }

    auto constexpr rooms_prefix = std::string_view{"/_matrix/client/v3/rooms/"};
    if (!starts_with(request.target, rooms_prefix))
    {
        log_diagnostic("request.route_not_found",
                       {
                           {"method", request.method,                                       false},
                           {"target", observability::sanitized_http_target(request.target), false},
                           {"status", "404",                                                false}
        });
        return response(404U, "route not found");
    }
    auto suffix = std::string_view{request.target}.substr(rooms_prefix.size());
    // Split any query string off the path so the suffix routing below still matches;
    // the join handler reads via/server_name candidate servers from it.
    auto request_query = std::string_view{};
    if (auto const query_start = suffix.find('?'); query_start != std::string_view::npos)
    {
        request_query = suffix.substr(query_start + 1U);
        suffix = suffix.substr(0U, query_start);
    }
    auto constexpr join_suffix = std::string_view{"/join"};
    auto constexpr send_suffix = std::string_view{"/send"};
    auto constexpr state_suffix = std::string_view{"/state"};

    if (request.method == "POST" && suffix.size() > join_suffix.size() &&
        suffix.substr(suffix.size() - join_suffix.size()) == join_suffix)
    {
        auto const room_id = core::percent_decode_path_component(suffix.substr(0U, suffix.size() - join_suffix.size()));
        auto const via_servers = parse_join_via_servers(request_query);
        if (!via_servers.has_value())
        {
            auto invalid =
                response(400U, matrix_error("M_INVALID_PARAM", "join server parameter must not contain NUL"));
            invalid.errcode = "M_INVALID_PARAM";
            return invalid;
        }
        // Keep a copy of the parsed third_party_signed object alive while
        // join_room uses it. The lambda below only returns a pointer into this
        // local storage, so the optional must outlive the join call.
        auto parsed_signed = std::optional<canonicaljson::Object>{};
        auto const* third_party_signed = [&]() -> canonicaljson::Object const* {
            if (request.body.empty())
            {
                return nullptr;
            }
            auto const parsed = canonicaljson::parse_lossless(request.body);
            if (parsed.error != canonicaljson::ParseError::none)
            {
                return nullptr;
            }
            auto const* obj = std::get_if<canonicaljson::Object>(&parsed.value.storage());
            if (obj == nullptr)
            {
                return nullptr;
            }
            auto const* tps = object_member(*obj, "third_party_signed");
            if (tps == nullptr)
            {
                return nullptr;
            }
            auto const* signed_obj = std::get_if<canonicaljson::Object>(&tps->storage());
            if (signed_obj == nullptr)
            {
                return nullptr;
            }
            parsed_signed = *signed_obj;
            return &*parsed_signed;
        }();
        log_diagnostic("room.join.dispatch",
                       {
                           {"room_id",            room_id,                                          false},
                           {"via_count",          std::to_string(via_servers->size()),              false},
                           {"third_party_signed", third_party_signed == nullptr ? "false" : "true", false}
        });
        auto const result = [&] {
            auto const released = RuntimeLockRelease{guard};
            return join_room(runtime, request.access_token, room_id, *via_servers, third_party_signed,
                             rate_limit_client_key(request, runtime.config.server()));
        }();
        log_diagnostic(result.ok ? "room.join.accepted" : "room.join.rejected",
                       {
                           {"room_id", room_id,                                                    false},
                           {"status",  std::to_string(result.status != 0U ? result.status : 403U), false},
                           {"reason",  result.ok ? std::string{"ok"} : result.reason,              false}
        });
        return response_from_room_operation(result);
    }
    if (request.method == "POST" && suffix.size() > send_suffix.size() &&
        suffix.substr(suffix.size() - send_suffix.size()) == send_suffix)
    {
        auto const room_id = core::percent_decode_path_component(suffix.substr(0U, suffix.size() - send_suffix.size()));
        log_diagnostic("room.event.dispatch",
                       {
                           {"room_id",    room_id,                             false},
                           {"body_bytes", std::to_string(request.body.size()), false}
        });
        auto result =
            send_event(runtime, request.access_token, room_id, request.body, request.origin_server_ts, request.sticky);
        log_diagnostic(result.ok ? "room.event.accepted" : "room.event.rejected",
                       {
                           {"room_id", room_id,                                                    false},
                           {"status",  std::to_string(result.status != 0U ? result.status : 403U), false},
                           {"reason",  result.ok ? std::string{"ok"} : result.reason,              false}
        });
        return response_from_room_operation(result);
    }
    if (request.method == "GET" && suffix.size() > state_suffix.size() &&
        suffix.substr(suffix.size() - state_suffix.size()) == state_suffix)
    {
        auto const room_id =
            core::percent_decode_path_component(suffix.substr(0U, suffix.size() - state_suffix.size()));
        return response_from_room_operation(fetch_room_state(runtime, request.access_token, room_id));
    }
    if (request.method == "PUT")
    {
        if (auto const path = room_state_put_path_parts(suffix); path.has_value())
        {
            auto const event_body = make_state_event_body(path->event_type, path->state_key, request.body);
            if (!event_body.has_value())
            {
                log_diagnostic("room.state_put.rejected",
                               {
                                   {"room_id",    path->room_id,                         false},
                                   {"event_type", path->event_type,                      false},
                                   {"reason",     "state content must be a JSON object", false}
                });
                return response(400U, "state content must be a JSON object");
            }
            auto result =
                send_event(runtime, request.access_token, path->room_id, *event_body, request.origin_server_ts);
            log_diagnostic(result.ok ? "room.state_put.accepted" : "room.state_put.rejected",
                           {
                               {"room_id",    path->room_id,                                              false},
                               {"event_type", path->event_type,                                           false},
                               {"status",     std::to_string(result.status != 0U ? result.status : 403U), false},
                               {"reason",     result.ok ? std::string{"ok"} : result.reason,              false}
            });
            return response_from_room_operation(result);
        }
    }
    log_diagnostic("request.route_not_found",
                   {
                       {"method", request.method,                                       false},
                       {"target", observability::sanitized_http_target(request.target), false},
                       {"status", "404",                                                false}
    });
    return response(404U, "route not found");
}

[[nodiscard]] auto handle_federation_http_request(HomeserverRuntime& runtime, LocalHttpRequest const& request)
    -> LocalHttpResponse
{
    auto const encoded_path = std::string_view{request.target}.substr(0U, request.target.find('?'));
    if (core::path_component_contains_nul(encoded_path))
    {
        // Refuse before routing/decoding or verified-worker replay (DB-6).
        // Keep the wire error structured and never reflect the target.
        auto refused = response(400U, matrix_error("M_INVALID_PARAM", "request path must not contain NUL"));
        refused.errcode = "M_INVALID_PARAM";
        return refused;
    }
    // As the federation proxy does (ADR-0913): text no JSON can carry is refused before it is decoded.
    if (!core::utf8_is_valid(core::percent_decode_path_component(encoded_path)))
    {
        auto refused = response(400U, matrix_error("M_INVALID_PARAM", "request path must be valid UTF-8"));
        refused.errcode = "M_INVALID_PARAM";
        return refused;
    }
    // 405 M_UNRECOGNIZED for a known path used with a method it does not serve, before the
    // runtime lock or any signature check (the same answer the federation proxy gives).
    if (auto const allow = federation_unsupported_method_allow(request.method, request.target); allow.has_value())
    {
        return federation_method_not_allowed_response(*allow);
    }
    auto signed_request_opt = std::optional<federation::SignedFederationRequest>{};
    auto onbind_request = false;

    {
        auto guard = RuntimeLock{runtime.mutex};
        if (!runtime.started)
        {
            return response(503U, matrix_error("M_UNKNOWN", "runtime not started"));
        }
        wire_federation_callbacks_impl(runtime);
        if (request.method == "GET" && request.target.substr(0U, request.target.find('?')) == "/_matrix/key/v2/server")
        {
            return response_from_operation(publish_server_signing_keys(runtime));
        }
        if (request.method == "GET" &&
            request.target.substr(0U, request.target.find('?')) == "/_matrix/federation/v1/openid/userinfo")
        {
            return federation_openid_userinfo_response(runtime, request);
        }
        if (request.method == "GET" && is_federation_version_endpoint(request.target))
        {
            auto const body =
                std::string{"{\"server\":{\"name\":\"Merovingian\",\"version\":\""} + MEROVINGIAN_VERSION + "\"}}";
            return response(200U, body);
        }
        if (request.method == "PUT" && is_federation_3pid_onbind_endpoint(request.target))
        {
            onbind_request = true;
        }
        else if (!starts_with(request.target, "/_matrix/federation/"))
        {
            return response(404U, matrix_error("M_UNRECOGNIZED", "route not found"));
        }

        if (onbind_request)
        {
            // Unauthenticated by the spec: handled below, outside this lock and with no signed request.
        }
        else if (request.sig_verified)
        {
            // #323: the main process already verified the X-Matrix signature and
            // forwarded only the verified identity over the authenticated IPC
            // channel. Build the signed request directly from the verified
            // fields (no raw signature crosses IPC) and mark it verified so
            // handle_inbound_federation_request skips the crypto check.
            auto req = federation::SignedFederationRequest{};
            req.method = request.method;
            req.target = request.target;
            req.origin = request.verified_origin;
            // The signed request object binds the destination to this server's
            // own name; the verifier must rebuild the payload with our name,
            // not the (untrusted) header claim, or a request signed for a
            // different server would verify here.
            req.destination = runtime.config.server().server_name;
            req.key_id = request.verified_key_id;
            req.now_ts = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                        std::chrono::system_clock::now().time_since_epoch())
                                                        .count());
            req.canonical_json_verified = true;
            req.signature_verified = true;
            req.body = request.body;
            req.remote_addr = rate_limit_client_key(request, runtime.config.server());
            signed_request_opt = std::move(req);
        }
        else
        {
            auto const x_matrix = federation::parse_x_matrix_authorization_header(request.access_token);
            if (x_matrix.has_value())
            {
                auto req = federation::SignedFederationRequest{};
                req.method = request.method;
                req.target = request.target;
                req.origin = x_matrix->origin;
                // The signed request object binds the destination to this server's
                // own name; the verifier must rebuild the payload with our name,
                // not the (untrusted) header claim, or a request signed for a
                // different server would verify here.
                req.destination = runtime.config.server().server_name;
                req.key_id = x_matrix->key_id;
                req.signature = x_matrix->signature;
                req.now_ts = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                            std::chrono::system_clock::now().time_since_epoch())
                                                            .count());
                req.canonical_json_verified = true;
                req.body = request.body;
                req.remote_addr = rate_limit_client_key(request, runtime.config.server());
                signed_request_opt = std::move(req);
            }
        }
        if (!onbind_request && !signed_request_opt.has_value())
        {
            // 502 rather than 401: Synapse propagates 401 from federation
            // responses to the client, triggering an automatic logout. Returning
            // 502 signals a server-side failure instead.
            return response(502U, matrix_error("M_UNKNOWN", "malformed federation authorization"));
        }
    }

    if (onbind_request)
    {
        // Spec: PUT /_matrix/federation/v1/3pid/onbind (identity server -> invited user's homeserver; no
        // authentication). The body is parsed and bounded, then acted on by notify_third_party_bind, which holds the
        // lock only while it reads or writes runtime state (ADR-0484).
        auto const parsed = federation::parse_third_party_bind_notification(request.body);
        if (!parsed.notification.has_value())
        {
            return response(400U, matrix_error("M_BAD_JSON", parsed.reason));
        }
        auto const result = notify_third_party_bind(runtime, *parsed.notification,
                                                    rate_limit_client_key(request, runtime.config.server()));
        if (!result.ok)
        {
            return response(result.status,
                            matrix_error(result.status == 429U ? "M_LIMIT_EXCEEDED" : "M_UNKNOWN", result.reason));
        }
        return response(200U, "{}");
    }

    // F-21 (ADR-0358): a federation worker is not asked to judge a request: main applied the admin's policy
    // rule and asked the policy server before forwarding it, and a worker's store holds no rules (PostgreSQL)
    // or a start-up snapshot (SQLite). Main, or any process that answers a request itself, judges it here.
    //
    // #415: the policy-server hook (when trust_safety.enabled and a policy_server_url is configured)
    // performs a synchronous outbound HTTP call, which can block for up to policy_server_timeout. It runs
    // outside runtime.mutex: that mutex guards runtime.started and most client-server dispatch paths that
    // re-enter the runtime, so holding it across a network call to a slow or unreachable policy server
    // would freeze the entire process, not just federation handling.
    if (!runtime.federation_policy_decided_upstream)
    {
        auto const decision = evaluate_inbound_federation_policy(runtime, signed_request_opt->origin, true);
        if (!decision.allowed)
        {
            auto const body =
                decision.reason.public_summary.empty() ? decision.reason.code : decision.reason.public_summary;
            return response(403U, matrix_error("M_FORBIDDEN", body));
        }
    }

    // The federation core protects its own bookkeeping, and production
    // callbacks re-enter HomeserverRuntime with narrower locks. Holding the
    // global runtime mutex here would serialize whole /send transactions.
    // ADR-0949: the PDUs of one transaction share one time for fetching missing history. In a federation worker the
    // PDU sink sends main what is left of it with each PDU.
    auto const recovery_scope =
        PduRecoveryScope{PduRecoveryScope::Work::inbound_request, pdu_recovery_deadline(runtime)};
    auto const federation_response =
        federation::handle_inbound_federation_request(runtime.federation, *signed_request_opt);
    auto response_headers = std::vector<std::pair<std::string, std::string>>{};
    if (!federation_response.content_type.empty())
    {
        response_headers.emplace_back("Content-Type", federation_response.content_type);
    }
    return response(federation_response.status, federation_response.body, std::move(response_headers));
}

auto fetch_remote_event_into_store(HomeserverRuntime& runtime, std::string_view room_id, std::string_view origin,
                                   std::string_view event_id, OutboundDeadline const& deadline) -> bool
{
    rooms::RoomVersionPolicy const* policy = nullptr;
    {
        auto const guard = RuntimeLock{runtime.mutex};
        if (runtime.database.persistent_store.events.find_in_room(room_id, event_id) !=
            runtime.database.persistent_store.events.end())
        {
            return true;
        }
        policy = stored_room_version_policy(runtime.database.persistent_store, room_id);
    }
    if (policy == nullptr)
    {
        return false;
    }
    auto const& limits = runtime.federation.config.backfill;
    auto budget = BackfillBudget{0U, limits.max_total_outbound_calls, deadline.end()};
    auto outbound_calls = std::size_t{0U};
    auto snapshot_calls = std::size_t{0U};
    // Spec: server-server-api.md GET /event/{eventId}. The event is verified (signature, hash, auth) before
    // it is stored, exactly as one recovered for a PDU: first against the state before it, when that is
    // held, otherwise against the state snapshot the origin names for it (/state_ids).
    auto const json = fetch_event_by_id(runtime, room_id, origin, event_id, *policy, outbound_calls, budget);
    if (!json.has_value())
    {
        return false;
    }
    if (verify_and_store_backfilled_event(runtime, room_id, origin, *json, *policy, budget))
    {
        return true;
    }
    if (budget.key_resolution_locally_denied)
    {
        return false;
    }
    return backfill_state_ids_snapshot(runtime, room_id, origin, event_id, *policy, outbound_calls, snapshot_calls,
                                       budget, HeldPdus{});
}

} // namespace merovingian::homeserver
