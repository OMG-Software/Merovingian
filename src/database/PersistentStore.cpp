// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/database/PersistentStore.hpp"

#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/core/DestinationDomain.hpp"
#include "merovingian/core/Utf8.hpp"
#include "merovingian/crypto/ConstantTime.hpp"
#include "merovingian/crypto/GenericHash.hpp"
#include "merovingian/database/AdminTotpRowText.hpp"
#include "merovingian/database/DeferredPduAwaits.hpp"
#include "merovingian/database/ExaminedRows.hpp"
#include "merovingian/database/MediaBlobRead.hpp"
#include "merovingian/database/MembershipProjection.hpp"
#include "merovingian/database/Migration.hpp"
#include "merovingian/database/MissingEventReferences.hpp"
#include "merovingian/database/OAuthStore.hpp"
#include "merovingian/database/OneTimeKeyClaim.hpp"
#include "merovingian/database/PersistentAccessToken.hpp"
#include "merovingian/database/PersistentAccountData.hpp"
#include "merovingian/database/PersistentAdminAction.hpp"
#include "merovingian/database/PersistentAppserviceDirectoryEntry.hpp"
#include "merovingian/database/PersistentAppserviceOutboxEntry.hpp"
#include "merovingian/database/PersistentAppserviceTxnCursor.hpp"
#include "merovingian/database/PersistentAuditEvent.hpp"
#include "merovingian/database/PersistentBlobReferenceCount.hpp"
#include "merovingian/database/PersistentClientTxnRecord.hpp"
#include "merovingian/database/PersistentCrossSigningKey.hpp"
#include "merovingian/database/PersistentDeferredPdu.hpp"
#include "merovingian/database/PersistentDevice.hpp"
#include "merovingian/database/PersistentDeviceKey.hpp"
#include "merovingian/database/PersistentDeviceListChange.hpp"
#include "merovingian/database/PersistentEventAuth.hpp"
#include "merovingian/database/PersistentEventEdge.hpp"
#include "merovingian/database/PersistentEventSignature.hpp"
#include "merovingian/database/PersistentFallbackKey.hpp"
#include "merovingian/database/PersistentFederationDestination.hpp"
#include "merovingian/database/PersistentFederationTransaction.hpp"
#include "merovingian/database/PersistentFilter.hpp"
#include "merovingian/database/PersistentForwardExtremity.hpp"
#include "merovingian/database/PersistentInvite.hpp"
#include "merovingian/database/PersistentKeyBackupSession.hpp"
#include "merovingian/database/PersistentKeyBackupVersion.hpp"
#include "merovingian/database/PersistentKeySignature.hpp"
#include "merovingian/database/PersistentLocalMedia.hpp"
#include "merovingian/database/PersistentLoginToken.hpp"
#include "merovingian/database/PersistentMediaBlob.hpp"
#include "merovingian/database/PersistentMembership.hpp"
#include "merovingian/database/PersistentNotification.hpp"
#include "merovingian/database/PersistentOneTimeKey.hpp"
#include "merovingian/database/PersistentOpenidToken.hpp"
#include "merovingian/database/PersistentPendingMediaUpload.hpp"
#include "merovingian/database/PersistentPolicyRule.hpp"
#include "merovingian/database/PersistentPresence.hpp"
#include "merovingian/database/PersistentProfile.hpp"
#include "merovingian/database/PersistentPusher.hpp"
#include "merovingian/database/PersistentReceipt.hpp"
#include "merovingian/database/PersistentRefreshToken.hpp"
#include "merovingian/database/PersistentRemoteMedia.hpp"
#include "merovingian/database/PersistentRemoteMediaRelease.hpp"
#include "merovingian/database/PersistentRoom.hpp"
#include "merovingian/database/PersistentRoomAlias.hpp"
#include "merovingian/database/PersistentServerSigningKey.hpp"
#include "merovingian/database/PersistentStateEvent.hpp"
#include "merovingian/database/PersistentStateTransition.hpp"
#include "merovingian/database/PersistentStoreBackend.hpp"
#include "merovingian/database/PersistentStoreOpenResult.hpp"
#include "merovingian/database/PersistentThreePidBinding.hpp"
#include "merovingian/database/PersistentToDeviceMessage.hpp"
#include "merovingian/database/PersistentUser.hpp"
#include "merovingian/database/PreparedCurrentState.hpp"
#include "merovingian/database/PreparedStateGroup.hpp"
#include "merovingian/database/PreparedStateUpdate.hpp"
#include "merovingian/database/ReceiptOrderIndex.hpp"
#include "merovingian/database/RedactionState.hpp"
#include "merovingian/database/RemoteInviteLedger.hpp"
#include "merovingian/database/RoomReloadSnapshot.hpp"
#include "merovingian/database/RowGroupIndex.hpp"
#include "merovingian/database/RowKeyIndex.hpp"
#include "merovingian/database/TrialByteHolders.hpp"
#include "merovingian/database/UnusableCredentials.hpp"
#include "merovingian/events/Limits.hpp"
#include "merovingian/observability/BoundedText.hpp"
#include "merovingian/observability/LogEventSeverity.hpp"
#include "merovingian/observability/SingleLog.hpp"
#include "merovingian/observability/StructuredLogField.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <functional>
#include <initializer_list>
#include <iterator>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <ranges>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace merovingian::database
{

namespace
{

    [[nodiscard]] auto current_epoch_ms() -> std::uint64_t
    {
        using namespace std::chrono;
        return static_cast<std::uint64_t>(duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count());
    }

    // Keeps the most recent `statement_capture_capacity` captured statements, dropping the oldest in one erase.
    // The caller holds `statement_capture_mutex`.
    auto drop_oldest_captured_statements(PersistentStore& store) -> void
    {
        auto& captured = store.captured_statements;
        if (captured.size() > store.statement_capture_capacity)
        {
            auto const excess = static_cast<std::ptrdiff_t>(captured.size() - store.statement_capture_capacity);
            captured.erase(captured.begin(), captured.begin() + excess);
        }
    }

} // namespace

namespace
{

    auto log_diagnostic(std::string_view event, std::vector<observability::StructuredLogField> fields,
                        observability::LogEventSeverity severity = observability::LogEventSeverity::debug) -> void
    {
        observability::log_diagnostic("persistent_store", event, fields, severity);
    }

    [[nodiscard]] auto record_statement(std::string name, std::string sql, std::vector<BoundValue> parameters = {})
        -> PreparedStatement
    {
        return {std::move(name), std::move(sql), std::move(parameters)};
    }

    [[nodiscard]] auto record_and_persist(PersistentStore& store, PreparedStatement statement) -> bool
    {
        if (!commit_persistent_transaction(store, {statement}))
        {
            return false;
        }
        return true;
    }

    // The write of the sync counter's high-water mark. A batch that takes positions carries one, so the positions and
    // the rows that use them commit together (ADR-0652).
    [[nodiscard]] auto sync_stream_watermark_statement(std::uint64_t watermark) -> PreparedStatement
    {
        return record_statement("upsert_sync_stream_watermark",
                                "INSERT INTO sync_stream_watermark (singleton, watermark) VALUES (1, $1) "
                                "ON CONFLICT (singleton) DO UPDATE SET watermark = excluded.watermark",
                                {
                                    {std::to_string(watermark), false}
        });
    }

    [[nodiscard]] auto token_is_hash(std::string_view token_hash) noexcept -> bool
    {
        return token_hash.starts_with("token-hash:v2:") || token_hash.starts_with("token-hash:v3:") ||
               token_hash.starts_with("token-hash:v4:");
    }

    [[nodiscard]] auto media_hash_is_valid(std::string_view hash_algorithm, std::string_view digest) noexcept -> bool
    {
        return !hash_algorithm.empty() && !digest.empty() && digest.find('/') == std::string_view::npos;
    }

    [[nodiscard]] auto top_level_json_string_field(std::string_view json, std::string_view field_name)
        -> std::optional<std::string>
    {
        auto const parsed = canonicaljson::parse_lossless(json);
        if (parsed.error != canonicaljson::ParseError::none)
        {
            return std::nullopt;
        }
        auto const* object = std::get_if<canonicaljson::Object>(&parsed.value.storage());
        if (object == nullptr)
        {
            return std::nullopt;
        }
        for (auto const& member : *object)
        {
            if (member.key == field_name)
            {
                auto const* value = std::get_if<std::string>(&member.value->storage());
                return value == nullptr ? std::nullopt : std::optional<std::string>{*value};
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] auto state_matches_event(PersistentEvent const& event, PersistentStateEvent const& state) -> bool
    {
        auto const event_type = top_level_json_string_field(event.json, "type");
        auto const state_key = top_level_json_string_field(event.json, "state_key");
        return event.event_id == state.event_id && event.room_id == state.room_id && event_type == state.event_type &&
               state_key == state.state_key;
    }

    [[nodiscard]] auto state_matches_persisted_event(PersistentStore const& store, PersistentStateEvent const& state)
        -> bool
    {
        auto const event = store.events.find(state.event_id);
        return event != store.events.end() && state_matches_event(*event, state);
    }

    [[nodiscard]] auto room_exists(PersistentStore const& store, std::string_view room_id) -> bool
    {
        return std::ranges::any_of(store.rooms, [room_id](PersistentRoom const& existing) {
            return existing.room_id == room_id;
        });
    }

    [[nodiscard]] auto room_alias_exists(PersistentStore const& store, std::string_view room_alias) -> bool
    {
        return store.room_aliases.contains(room_alias);
    }

    [[nodiscard]] auto membership_exists(PersistentStore const& store, PersistentMembership const& membership) -> bool
    {
        return find_membership_row(store, membership.room_id, membership.user_id) != nullptr;
    }

    [[nodiscard]] auto serialize_invite_state_events_json(std::vector<std::string> const& event_json)
        -> std::optional<std::string>
    {
        auto events = canonicaljson::Array{};
        events.reserve(event_json.size());
        for (auto const& entry_json : event_json)
        {
            auto const parsed = canonicaljson::parse_lossless(entry_json);
            if (parsed.error != canonicaljson::ParseError::none)
            {
                return std::nullopt;
            }
            events.push_back(std::move(parsed.value));
        }
        auto serialized = canonicaljson::serialize_canonical(canonicaljson::Value{std::move(events)});
        if (serialized.error != canonicaljson::CanonicalJsonError::none)
        {
            return std::nullopt;
        }
        return serialized.output;
    }

    [[nodiscard]] auto event_exists(PersistentStore const& store, std::string_view event_id) -> bool
    {
        return store.events.contains(event_id);
    }

    // Composite key for the in-memory state_transitions index. NUL bytes are safe
    // separators because Matrix event type/state key/room/event identifiers never
    // contain embedded NUL.
    [[nodiscard]] auto state_transition_index_key(std::string_view room_id, std::string_view event_type,
                                                  std::string_view state_key, std::string_view event_id) -> std::string
    {
        auto key = std::string{};
        key.reserve(room_id.size() + event_type.size() + state_key.size() + event_id.size() + 4U);
        key.append(room_id);
        key.push_back('\0');
        key.append(event_type);
        key.push_back('\0');
        key.append(state_key);
        key.push_back('\0');
        key.append(event_id);
        return key;
    }

    // Walk backwards through the event graph from a state event's prev_events
    // looking for the first applied state event that matches the same
    // (room_id, event_type, state_key) tuple. The immediate predecessor is also
    // checked directly against auth_events first because Matrix requires a state
    // event's auth_events to contain the previous state event for the same tuple.
    // This produces the predecessor needed for unsigned.replaces_state on
    // federated state events, which may not be the same as the local arrival-time
    // current_state for that tuple when forks exist.
    [[nodiscard]] auto find_predecessor_state_event_id(PersistentStore const& store, std::string_view room_id,
                                                       std::string_view event_type, std::string_view state_key,
                                                       std::vector<std::string> const& prev_event_ids,
                                                       std::vector<std::string> const& auth_event_ids,
                                                       std::size_t max_depth = 50U) -> std::string
    {
        for (auto const& id : auth_event_ids)
        {
            if (find_state_transition(store, room_id, event_type, state_key, id) != nullptr)
            {
                return std::string{id};
            }
        }

        auto visited = std::unordered_set<std::string>{};
        auto queue = std::deque<std::string>{};
        for (auto const& id : prev_event_ids)
        {
            if (visited.insert(id).second)
            {
                queue.push_back(id);
            }
        }

        for (auto depth = std::size_t{0U}; depth < max_depth && !queue.empty(); ++depth)
        {
            auto const level_size = queue.size();
            for (auto index = std::size_t{0U}; index < level_size; ++index)
            {
                auto id = std::move(queue.front());
                queue.pop_front();
                if (find_state_transition(store, room_id, event_type, state_key, id) != nullptr)
                {
                    return std::string{id};
                }
                auto const event = store.events.find(id);
                if (event == store.events.end())
                {
                    continue;
                }
                for (auto const& parent : event->prev_event_ids)
                {
                    if (visited.insert(parent).second)
                    {
                        queue.push_back(parent);
                    }
                }
            }
        }
        return {};
    }

    [[nodiscard]] auto device_exists(PersistentStore const& store, PersistentDevice const& device) -> bool
    {
        auto found = false;
        for_each_user_device(store, device.user_id, [&](PersistentDevice const& existing) {
            found = existing.device_id == device.device_id;
            return !found;
        });
        return found;
    }

    [[nodiscard]] auto access_token_exists(PersistentStore const& store, std::string_view token_hash) -> bool
    {
        return store.access_tokens.contains(token_hash);
    }

    [[nodiscard]] auto refresh_token_exists(PersistentStore const& store, std::string_view token_hash) -> bool
    {
        return store.refresh_tokens.contains(token_hash);
    }

    [[nodiscard]] auto federation_transaction_is_valid(PersistentFederationTransaction const& transaction) noexcept
        -> bool
    {
        return !transaction.transaction_id.empty() && !transaction.server_name.empty() && !transaction.method.empty() &&
               !transaction.target.empty() && !transaction.origin.empty() && !transaction.body.empty();
    }

    [[nodiscard]] auto key_payload_is_valid(std::string_view json) noexcept -> bool
    {
        return !json.empty();
    }

    [[nodiscard]] auto sensitive_value(std::string_view value) -> BoundValue
    {
        return {std::string{value}, true};
    }

    [[nodiscard]] auto public_value(std::string_view value) -> BoundValue
    {
        return {std::string{value}, false};
    }

    // The longest name, key ID, signature or event ID a graph row holds. The spec bounds server names, key IDs and
    // event IDs at 255 bytes (appendices, "Identifier Grammar"), and an Ed25519 signature is 86 base64 characters.
    constexpr auto max_graph_value_bytes = std::size_t{255U};

    // Printable ASCII without a space, 1 to 255 bytes: every server name, key ID and base64 signature is, and both
    // backends take any such text whatever the database's encoding.
    [[nodiscard]] auto signature_value_is_storable(std::string_view value) noexcept -> bool
    {
        return !value.empty() && value.size() <= max_graph_value_bytes &&
               std::ranges::all_of(value, [](char character) {
                   return character > ' ' && character <= '~';
               });
    }

    [[nodiscard]] auto referenced_event_id_is_storable(std::string_view event_id) noexcept -> bool
    {
        return !event_id.empty() && event_id.size() <= max_graph_value_bytes &&
               event_id.find('\0') == std::string_view::npos && core::utf8_is_valid(event_id);
    }

    auto keep_storable_event_ids(std::vector<std::string>& event_ids) -> void
    {
        auto seen = std::set<std::string>{};
        std::erase_if(event_ids, [&seen](std::string const& event_id) {
            return !referenced_event_id_is_storable(event_id) || !seen.insert(event_id).second;
        });
    }

    // Leaves in the event's relations only what its graph rows can hold (ADR-0897). A peer writes these lists: of the
    // signatures only the sending server's is verified, so any other entry is junk its author chose, and an ID may be
    // repeated. A row the backend refuses would fail the whole transaction, and with it an event that is valid. What is
    // dropped names no key and no event this server can hold; `event.json` keeps every entry. Both writers call this
    // before they build a statement, so the statements, the rows in memory and the event in memory agree.
    auto keep_storable_event_relations(PersistentEvent& event) -> void
    {
        keep_storable_event_ids(event.prev_event_ids);
        keep_storable_event_ids(event.auth_event_ids);
        auto seen = std::set<std::pair<std::string, std::string>>{};
        std::erase_if(event.signatures, [&seen](events::EventSignature const& signature) {
            return !signature_value_is_storable(signature.server_name) ||
                   !signature_value_is_storable(signature.key_id) ||
                   !signature_value_is_storable(signature.signature) ||
                   !seen.emplace(signature.server_name, signature.key_id).second;
        });
    }

    auto append_event_graph_statements(std::vector<PreparedStatement>& statements, PersistentEvent const& event) -> void
    {
        for (auto const& prev_event_id : event.prev_event_ids)
        {
            statements.push_back(record_statement("insert_event_edge", "INSERT INTO event_edges VALUES ($1, $2)",
                                                  {public_value(event.event_id), public_value(prev_event_id)}));
        }
        for (auto const& auth_event_id : event.auth_event_ids)
        {
            statements.push_back(record_statement("insert_event_auth", "INSERT INTO event_auth VALUES ($1, $2)",
                                                  {public_value(event.event_id), public_value(auth_event_id)}));
        }
        for (auto const& signature : event.signatures)
        {
            statements.push_back(
                record_statement("insert_event_signature", "INSERT INTO event_signatures VALUES ($1, $2, $3, $4)",
                                 {public_value(event.event_id), public_value(signature.server_name),
                                  public_value(signature.key_id), sensitive_value(signature.signature)}));
        }
    }

    auto append_event_graph_rows(PersistentStore& store, PersistentEvent const& event) -> void
    {
        for (auto const& prev_event_id : event.prev_event_ids)
        {
            store.event_edges.push_back({event.event_id, prev_event_id});
        }
        for (auto const& auth_event_id : event.auth_event_ids)
        {
            store.event_auth.push_back({event.event_id, auth_event_id});
        }
        for (auto const& signature : event.signatures)
        {
            store.event_signatures.push_back(
                {event.event_id, signature.server_name, signature.key_id, signature.signature});
        }
    }

} // namespace

// Serialise a token expiry time_point to the TEXT column form: epoch
// milliseconds as a decimal string, or the empty string for "no expiry"
// (nullopt / legacy rows). Round-trips with parse_expires_at. Exposed so the
// SQLite/PostgreSQL store hydration can use the same encoding.
[[nodiscard]] auto expires_at_text(std::optional<std::chrono::system_clock::time_point> const& expires_at)
    -> std::string
{
    if (!expires_at.has_value())
    {
        return {};
    }
    auto const ms = std::chrono::duration_cast<std::chrono::milliseconds>(expires_at->time_since_epoch()).count();
    return std::to_string(ms);
}

// Parse the TEXT column form back into a time_point. Empty string means no
// expiry (nullopt).
//
// 0.12.5 audit, finding 24: a malformed value used to parse as nullopt — "no
// expiry" — so a corrupt or attacker-modified row turned a token that should
// have expired into a permanent credential. It now parses as the epoch, which
// every expiry comparison in the codebase reads as long past, so the token is
// rejected. Fail closed: the cost of being wrong is one re-login, and the cost
// of the previous behaviour was a credential that never expires.
[[nodiscard]] auto parse_expires_at(std::string_view text) -> std::optional<std::chrono::system_clock::time_point>
{
    if (text.empty())
    {
        return std::nullopt;
    }
    auto constexpr already_expired = std::chrono::system_clock::time_point{};
    auto buffer = std::string{text};
    char* end = nullptr;
    errno = 0;
    auto const ms = std::strtoll(buffer.c_str(), &end, 10);
    if (end == buffer.c_str() || *end != '\0' || errno != 0)
    {
        return already_expired;
    }
    return std::chrono::system_clock::time_point{std::chrono::milliseconds{ms}};
}

[[nodiscard]] auto open_persistent_store(SchemaState existing_state) -> PersistentStoreOpenResult
{
    auto plan = migration_plan_for(existing_state);
    auto applied = apply_migration_plan(std::move(existing_state), plan);
    if (!applied.ok)
    {
        return {false, applied.reason, {}};
    }
    auto store = PersistentStore{};
    store.open = true;
    store.schema = std::move(applied.state);
    auto compatibility = validate_persistent_store(store);
    if (!compatibility.valid)
    {
        return {false, compatibility.reason, {}};
    }
    return {true, {}, std::move(store)};
}

[[nodiscard]] auto validate_persistent_store(PersistentStore const& store) -> MigrationValidationResult
{
    if (!store.open)
    {
        return {false, "persistent store is not open"};
    }
    auto compatibility = schema_state_is_compatible(store.schema);
    if (!compatibility.valid)
    {
        return compatibility;
    }
    for (auto const& token : store.access_tokens)
    {
        if (!token_is_hash(token.token_hash))
        {
            return {false, "access token is not stored as a hash"};
        }
    }
    for (auto const& token : store.refresh_tokens)
    {
        if (!token_is_hash(token.token_hash))
        {
            return {false, "refresh token is not stored as a hash"};
        }
    }
    for (auto const& invite : store.invites)
    {
        if (invite.room_id.empty() || invite.user_id.empty() || invite.sender_user_id.empty() ||
            invite.event_id.empty() || invite.signed_event_json.empty())
        {
            return {false, "invite metadata is incomplete"};
        }
    }
    for (auto const& media : store.local_media)
    {
        if (!media_hash_is_valid(media.hash_algorithm, media.digest) || media.size_bytes == 0U)
        {
            return {false, "local media metadata is incomplete"};
        }
    }
    for (auto const& blob : store.media_blobs)
    {
        if (blob.storage_id.empty() || !media_hash_is_valid(blob.hash_algorithm, blob.digest) || blob.size_bytes == 0U)
        {
            return {false, "media blob metadata is incomplete"};
        }
    }
    for (auto const& rule : store.policy_rules)
    {
        if (rule.rule_id.empty() || rule.scope.empty() || rule.entity.empty() || rule.action.empty())
        {
            return {false, "policy rule metadata is incomplete"};
        }
    }
    return {true, {}};
}

auto set_write_connection_limit(PersistentStore& store, std::uint32_t limit) -> void
{
    store.write_connection_limit = std::max(limit, std::uint32_t{1U});
    // The SQLite write pool keeps its one connection (ADR-0834).
    if (store.postgresql_write_pool != nullptr)
    {
        detail::set_write_pool_limit(*store.postgresql_write_pool, store.write_connection_limit);
    }
}

auto write_connections_opened(PersistentStore const& store) -> std::uint64_t
{
    return (store.sqlite_write_pool != nullptr ? detail::write_pool_opened(*store.sqlite_write_pool) : 0U) +
           (store.postgresql_write_pool != nullptr ? detail::write_pool_opened(*store.postgresql_write_pool) : 0U);
}

[[nodiscard]] auto commit_persistent_transaction(PersistentStore& store,
                                                 std::vector<PreparedStatement> const& statements) -> bool
{
    if (statements.empty())
    {
        return true;
    }
    for (auto const& statement : statements)
    {
        if (!prepared_statement_is_valid(statement).valid)
        {
            return false;
        }
    }
    if (store.test_before_backend_commit)
    {
        store.test_before_backend_commit(statements.size());
    }
    if (!detail::persist_transaction_to_backend(store, statements))
    {
        return false;
    }
    {
        // AUTH-11: retain nothing unless a test opted in, and never more than the
        // configured capacity. Password hashes and token hashes must not outlive
        // the commit in process memory.
        auto const lk = store.statement_capture_mutex.acquire();
        ++store.committed_transactions;
        if (store.statement_capture_capacity != 0U)
        {
            store.captured_statements.insert(store.captured_statements.end(), statements.begin(), statements.end());
            drop_oldest_captured_statements(store);
        }
    }
    return true;
}

namespace
{

    // A key made of several parts, separated by NUL (which no Matrix identifier may hold).
    [[nodiscard]] auto composite_key(std::initializer_list<std::string_view> parts) -> std::string
    {
        auto key = std::string{};
        for (auto const part : parts)
        {
            key.append(part);
            key.push_back('\0');
        }
        return key;
    }

    // The positions the index lists under `group`, when it is in step with `rows` and every position names a row
    // that `matches`; nullopt when the caller must scan instead (ADR-0603).
    template <typename Row, typename Matches>
    [[nodiscard]] auto indexed_positions(RowGroupIndex const& index, std::vector<Row> const& rows,
                                         std::string const& group, Matches matches)
        -> std::optional<std::vector<std::size_t>>
    {
        if (!index.in_step(rows.size()))
        {
            return std::nullopt;
        }
        auto positions = std::vector<std::size_t>{};
        auto consistent = true;
        index.for_each(group, [&](std::size_t position) {
            if (position >= rows.size() || !matches(rows[position]))
            {
                consistent = false;
                return false;
            }
            positions.push_back(position);
            return true;
        });
        if (!consistent)
        {
            return std::nullopt;
        }
        return positions;
    }

    // Erases the row at `position` by moving the last row into its place, and keeps the index in step. An index
    // that was already stale is rebuilt, not patched: a stale index whose count happens to match the vector again
    // would otherwise be trusted.
    template <typename Row, typename GroupOf>
    auto erase_row_swap(std::vector<Row>& rows, RowGroupIndex& index, std::size_t position, GroupOf group_of) -> void
    {
        auto const old_count = rows.size();
        auto const was_in_step = index.in_step(old_count);
        auto const erased_group = was_in_step ? group_of(rows[position]) : std::string{};
        auto const last_group = was_in_step ? group_of(rows.back()) : std::string{};
        if (position + 1U != old_count)
        {
            rows[position] = std::move(rows.back());
        }
        rows.pop_back();
        if (was_in_step)
        {
            index.erase_swap(position, erased_group, last_group, old_count);
        }
        else
        {
            index.rebuild(rows, group_of);
        }
    }

    // Erases every position in `positions` (any order) with `erase_row_swap`. Highest first, so the row moved
    // into a gap is never one still to be erased.
    template <typename Row, typename GroupOf>
    auto erase_rows_swap(std::vector<Row>& rows, RowGroupIndex& index, std::vector<std::size_t> positions,
                         GroupOf group_of) -> void
    {
        std::ranges::sort(positions, std::greater<>{});
        for (auto const position : positions)
        {
            erase_row_swap(rows, index, position, group_of);
        }
    }

    // The positions of the rows whose key is `group`, through the index while it is in step and by a scan of every
    // row otherwise. `counter` gets the rows read.
    template <typename Row, typename GroupOf>
    [[nodiscard]] auto positions_in_group(RowGroupIndex const& index, std::vector<Row> const& rows,
                                          std::string const& group, GroupOf group_of, ExaminedRows const& counter)
        -> std::vector<std::size_t>
    {
        auto indexed = indexed_positions(index, rows, group, [&](Row const& row) {
            return group_of(row) == group;
        });
        if (indexed.has_value())
        {
            counter.add(indexed->size());
            return std::move(*indexed);
        }
        counter.add(rows.size());
        auto positions = std::vector<std::size_t>{};
        for (auto position = std::size_t{0U}; position < rows.size(); ++position)
        {
            if (group_of(rows[position]) == group)
            {
                positions.push_back(position);
            }
        }
        return positions;
    }

    // The first row under `group` that satisfies `wanted`.
    template <typename Row, typename GroupOf, typename Wanted>
    [[nodiscard]] auto find_in_group(RowGroupIndex const& index, std::vector<Row> const& rows, std::string const& group,
                                     GroupOf group_of, Wanted wanted, ExaminedRows const& counter)
        -> std::optional<std::size_t>
    {
        if (index.in_step(rows.size()))
        {
            auto found = std::optional<std::size_t>{};
            auto consistent = true;
            index.for_each(group, [&](std::size_t position) {
                counter.add(1U);
                if (position >= rows.size() || group_of(rows[position]) != group)
                {
                    consistent = false;
                    return false;
                }
                if (wanted(rows[position]))
                {
                    found = position;
                    return false;
                }
                return true;
            });
            if (consistent)
            {
                return found;
            }
        }
        counter.add(rows.size());
        for (auto position = std::size_t{0U}; position < rows.size(); ++position)
        {
            if (group_of(rows[position]) == group && wanted(rows[position]))
            {
                return position;
            }
        }
        return std::nullopt;
    }

    // Erases every row under `group` that satisfies `wanted`.
    template <typename Row, typename GroupOf, typename Wanted>
    auto erase_from_group(std::vector<Row>& rows, RowGroupIndex& index, std::string const& group, GroupOf group_of,
                          Wanted wanted, ExaminedRows const& counter) -> void
    {
        auto positions = positions_in_group(index, rows, group, group_of, counter);
        std::erase_if(positions, [&](std::size_t position) {
            return !wanted(rows[position]);
        });
        erase_rows_swap(rows, index, std::move(positions), group_of);
    }

    [[nodiscard]] auto user_key_of(PersistentUser const& user) -> std::string
    {
        return user.user_id;
    }
    [[nodiscard]] auto device_group_of(PersistentDevice const& device) -> std::string
    {
        return device.user_id;
    }
    [[nodiscard]] auto device_key_group_of(PersistentDeviceKey const& key) -> std::string
    {
        return key.user_id;
    }
    // The key of a signature row (signer, target user, target key), its signer, and its target (user, key): the
    // three indexes beside `key_signatures` (run-3 C14, ADR-0672).
    [[nodiscard]] auto key_signature_key_of(PersistentKeySignature const& signature) -> std::string
    {
        return composite_key({signature.signer_user_id, signature.target_user_id, signature.target_device_id});
    }
    [[nodiscard]] auto key_signature_signer_of(PersistentKeySignature const& signature) -> std::string
    {
        return signature.signer_user_id;
    }
    [[nodiscard]] auto key_signature_target_key_of(PersistentKeySignature const& signature) -> std::string
    {
        return composite_key({signature.target_user_id, signature.target_device_id});
    }
    [[nodiscard]] auto key_signature_indexes_in_step(PersistentStore const& store) -> bool
    {
        auto const rows = store.key_signatures.size();
        return store.key_signature_indexed_rows == rows && store.key_signature_key_index.in_step(rows) &&
               store.key_signature_signer_index.in_step(rows) && store.key_signature_target_key_index.in_step(rows);
    }
    [[nodiscard]] auto one_time_key_group_of(PersistentOneTimeKey const& key) -> std::string
    {
        return composite_key({key.user_id, key.device_id});
    }
    [[nodiscard]] auto fallback_key_group_of(PersistentFallbackKey const& key) -> std::string
    {
        return composite_key({key.user_id, key.device_id});
    }
    [[nodiscard]] auto cross_signing_key_group_of(PersistentCrossSigningKey const& key) -> std::string
    {
        return key.user_id;
    }
    [[nodiscard]] auto backup_session_key_of(PersistentKeyBackupSession const& session) -> std::string
    {
        return composite_key({session.user_id, session.version, session.room_id, session.session_id});
    }
    [[nodiscard]] auto backup_session_group_of(PersistentKeyBackupSession const& session) -> std::string
    {
        return composite_key({session.user_id, session.version});
    }
    [[nodiscard]] auto backup_version_group_of(PersistentKeyBackupVersion const& version) -> std::string
    {
        return version.user_id;
    }

    // Each writer calls its `sync_*` first, so an index a direct edit of the vector left stale is rebuilt before
    // the writer relies on it, and its `note_*` after appending a row.
    auto sync_user_index(PersistentStore& store) -> void
    {
        if (!store.user_index.in_step(store.users.size()))
        {
            store.user_index.rebuild(store.users, user_key_of);
        }
    }
    auto sync_device_index(PersistentStore& store) -> void
    {
        if (!store.device_user_index.in_step(store.devices.size()))
        {
            store.device_user_index.rebuild(store.devices, device_group_of);
        }
    }
    auto sync_device_key_index(PersistentStore& store) -> void
    {
        if (!store.device_key_user_index.in_step(store.device_keys.size()))
        {
            store.device_key_user_index.rebuild(store.device_keys, device_key_group_of);
        }
    }
    auto sync_one_time_key_index(PersistentStore& store) -> void
    {
        if (!store.one_time_key_device_index.in_step(store.one_time_keys.size()))
        {
            store.one_time_key_device_index.rebuild(store.one_time_keys, one_time_key_group_of);
        }
    }
    auto sync_fallback_key_index(PersistentStore& store) -> void
    {
        if (!store.fallback_key_device_index.in_step(store.fallback_keys.size()))
        {
            store.fallback_key_device_index.rebuild(store.fallback_keys, fallback_key_group_of);
        }
    }
    auto sync_cross_signing_key_index(PersistentStore& store) -> void
    {
        if (!store.cross_signing_key_user_index.in_step(store.cross_signing_keys.size()))
        {
            store.cross_signing_key_user_index.rebuild(store.cross_signing_keys, cross_signing_key_group_of);
        }
    }
    auto sync_key_backup_session_indexes(PersistentStore& store) -> void
    {
        if (!store.key_backup_session_index.in_step(store.key_backup_sessions.size()))
        {
            store.key_backup_session_index.rebuild(store.key_backup_sessions, backup_session_key_of);
        }
        if (!store.key_backup_version_session_index.in_step(store.key_backup_sessions.size()))
        {
            store.key_backup_version_session_index.rebuild(store.key_backup_sessions, backup_session_group_of);
        }
    }
    auto sync_key_backup_version_index(PersistentStore& store) -> void
    {
        if (!store.key_backup_user_version_index.in_step(store.key_backup_versions.size()))
        {
            store.key_backup_user_version_index.rebuild(store.key_backup_versions, backup_version_group_of);
        }
    }
    auto sync_membership_key_index(PersistentStore& store) -> void
    {
        if (!store.membership_key_index.in_step(store.memberships.size()))
        {
            store.membership_key_index.rebuild(store.memberships, [](PersistentMembership const& membership) {
                return composite_key({membership.room_id, membership.user_id});
            });
        }
    }

    [[nodiscard]] auto to_device_recipient_group_of(PersistentToDeviceMessage const& row) -> std::string
    {
        return composite_key({row.target_user_id, row.target_device_id});
    }
    [[nodiscard]] auto to_device_user_group_of(PersistentToDeviceMessage const& row) -> std::string
    {
        return row.target_user_id;
    }
    auto sync_to_device_indexes(PersistentStore& store) -> void
    {
        if (!store.to_device_recipient_index.in_step(store.to_device_messages.size()))
        {
            store.to_device_recipient_index.rebuild(store.to_device_messages, to_device_recipient_group_of);
        }
        if (!store.to_device_user_index.in_step(store.to_device_messages.size()))
        {
            store.to_device_user_index.rebuild(store.to_device_messages, to_device_user_group_of);
        }
    }

    // The device-list, filter and presence indexes (ADR-0659).
    [[nodiscard]] auto device_list_observer_group_of(PersistentDeviceListChange const& row) -> std::string
    {
        return row.observer_user_id;
    }
    [[nodiscard]] auto filter_user_group_of(PersistentFilter const& row) -> std::string
    {
        return row.user_id;
    }
    [[nodiscard]] auto presence_user_key_of(PersistentPresence const& row) -> std::string
    {
        return row.user_id;
    }
    [[nodiscard]] auto device_list_pair_group_of(PersistentDeviceListChange const& row) -> std::string
    {
        return composite_key({row.observer_user_id, row.subject_user_id});
    }
    auto sync_device_list_indexes(PersistentStore& store) -> void
    {
        if (!store.device_list_observer_index.in_step(store.device_list_changes.size()))
        {
            store.device_list_observer_index.rebuild(store.device_list_changes, device_list_observer_group_of);
        }
        if (!store.device_list_pair_index.in_step(store.device_list_changes.size()))
        {
            store.device_list_pair_index.rebuild(store.device_list_changes, device_list_pair_group_of);
        }
    }
    auto sync_filter_index(PersistentStore& store) -> void
    {
        if (!store.filter_user_index.in_step(store.filters.size()))
        {
            store.filter_user_index.rebuild(store.filters, filter_user_group_of);
        }
    }
    auto sync_presence_index(PersistentStore& store) -> void
    {
        if (!store.presence_user_index.in_step(store.presence_states.size()))
        {
            store.presence_user_index.rebuild(store.presence_states, presence_user_key_of);
        }
    }

    // The receipt indexes (ADR-0737): by room, and by (room, user). A receipt's room and user never change in place,
    // so an upsert that replaces a row leaves both indexes as they are.
    [[nodiscard]] auto receipt_room_group_of(PersistentReceipt const& row) -> std::string
    {
        return row.room_id;
    }
    [[nodiscard]] auto receipt_user_room_group_of(PersistentReceipt const& row) -> std::string
    {
        return composite_key({row.room_id, row.user_id});
    }
    [[nodiscard]] auto receipt_is_remote(PersistentStore const& store, PersistentReceipt const& row) -> bool
    {
        // The part of the user ID after its first colon is the server name.
        auto const colon = row.user_id.find(':');
        auto const server =
            colon == std::string::npos ? std::string_view{} : std::string_view{row.user_id}.substr(colon + 1U);
        return server != store.local_server_name;
    }
    // A receipt filed under a thread root, not the main timeline or no thread (ADR-0737).
    [[nodiscard]] auto is_threaded_receipt(PersistentReceipt const& receipt) noexcept -> bool
    {
        return !receipt.thread_id.empty() && receipt.thread_id != main_receipt_thread_id;
    }
    // The four parts that make a receipt the same one (ADR-0959).
    [[nodiscard]] auto receipt_key_of(PersistentReceipt const& row) -> std::string
    {
        return composite_key({row.room_id, row.receipt_type, row.user_id, row.thread_id});
    }
    [[nodiscard]] auto receipt_order_row_of(PersistentStore const& store, PersistentReceipt const& row)
        -> ReceiptOrderIndex::Row
    {
        return {row.stream_id, receipt_user_room_group_of(row), receipt_is_remote(store, row),
                is_threaded_receipt(row)};
    }
    [[nodiscard]] auto receipt_order_index_in_step(PersistentStore const& store) noexcept -> bool
    {
        return store.receipt_order_index.in_step(store.receipts.size(), store.local_server_name);
    }
    auto rebuild_receipt_order_index(PersistentStore& store) -> void
    {
        store.receipt_order_index.clear();
        auto position = std::size_t{0U};
        for (auto const& row : store.receipts)
        {
            store.receipt_order_index.add(receipt_order_row_of(store, row), position);
            ++position;
        }
        store.receipt_order_index.built_for(store.receipts.size(), store.local_server_name);
    }
    auto sync_receipt_indexes(PersistentStore& store) -> void
    {
        if (!store.receipt_room_index.in_step(store.receipts.size()))
        {
            store.receipt_room_index.rebuild(store.receipts, receipt_room_group_of);
        }
        if (!store.receipt_user_room_index.in_step(store.receipts.size()))
        {
            store.receipt_user_room_index.rebuild(store.receipts, receipt_user_room_group_of);
        }
        if (!store.receipt_key_index.in_step(store.receipts.size()))
        {
            store.receipt_key_index.rebuild(store.receipts, receipt_key_of);
        }
        if (!receipt_order_index_in_step(store))
        {
            rebuild_receipt_order_index(store);
        }
    }
    // Erases the receipt row at `position` by moving the last row into its place, keeping the indexes in step. The
    // indexes must be in step: every caller syncs them first.
    auto erase_receipt_position(PersistentStore& store, std::size_t position) -> void
    {
        auto& rows = store.receipts;
        auto const old_count = rows.size();
        auto const last = old_count - 1U;
        auto const erased_room = receipt_room_group_of(rows[position]);
        auto const last_room = receipt_room_group_of(rows.back());
        auto const erased_key = receipt_key_of(rows[position]);
        auto const last_key = receipt_key_of(rows.back());
        auto const erased = receipt_order_row_of(store, rows[position]);
        auto const moved = receipt_order_row_of(store, rows.back());
        store.receipt_order_index.remove(erased, position);
        if (position != last)
        {
            store.receipt_order_index.remove(moved, last);
            store.receipt_order_index.add(moved, position);
            rows[position] = std::move(rows.back());
        }
        rows.pop_back();
        store.receipt_room_index.erase_swap(position, erased_room, last_room, old_count);
        store.receipt_user_room_index.erase_swap(position, erased.group, moved.group, old_count);
        store.receipt_key_index.erase_swap(position, erased_key, last_key, old_count);
        store.receipt_order_index.built_for(rows.size(), store.local_server_name);
    }
    // Appends `row`, keeping the indexes in step. The indexes must be in step.
    auto append_receipt_row(PersistentStore& store, PersistentReceipt row) -> void
    {
        store.receipts.push_back(std::move(row));
        auto const& added = store.receipts.back();
        auto const rows = store.receipts.size();
        store.receipt_room_index.note_appended(rows, receipt_room_group_of(added));
        store.receipt_user_room_index.note_appended(rows, receipt_user_room_group_of(added));
        store.receipt_key_index.note_appended(rows, receipt_key_of(added));
        store.receipt_order_index.add(receipt_order_row_of(store, added), rows - 1U);
        store.receipt_order_index.built_for(rows, store.local_server_name);
    }
    // Puts `row` in the place of the row at `position`, which has the same key: only its order changes. The indexes
    // must be in step.
    auto replace_receipt_row(PersistentStore& store, std::size_t position, PersistentReceipt row) -> void
    {
        store.receipt_order_index.remove(receipt_order_row_of(store, store.receipts[position]), position);
        store.receipts[position] = std::move(row);
        store.receipt_order_index.add(receipt_order_row_of(store, store.receipts[position]), position);
    }

    // Erases the rows at `positions` (any order), each by moving the last row into its place, so
    // `to_device_messages` has no meaningful order. Highest first, so the row moved into a gap is never one still
    // to be erased. The indexes must be in step: every caller syncs them first.
    auto erase_to_device_positions(PersistentStore& store, std::vector<std::size_t> positions) -> void
    {
        auto& rows = store.to_device_messages;
        std::ranges::sort(positions, std::greater<>{});
        for (auto const position : positions)
        {
            auto const old_count = rows.size();
            auto const erased_recipient = to_device_recipient_group_of(rows[position]);
            auto const last_recipient = to_device_recipient_group_of(rows.back());
            auto const erased_user = to_device_user_group_of(rows[position]);
            auto const last_user = to_device_user_group_of(rows.back());
            if (position + 1U != old_count)
            {
                rows[position] = std::move(rows.back());
            }
            rows.pop_back();
            store.to_device_recipient_index.erase_swap(position, erased_recipient, last_recipient, old_count);
            store.to_device_user_index.erase_swap(position, erased_user, last_user, old_count);
        }
    }

    // The same for `device_list_changes` and its two indexes (ADR-0898).
    auto erase_device_list_positions(PersistentStore& store, std::vector<std::size_t> positions) -> void
    {
        auto& rows = store.device_list_changes;
        std::ranges::sort(positions, std::greater<>{});
        for (auto const position : positions)
        {
            auto const old_count = rows.size();
            auto const erased_observer = device_list_observer_group_of(rows[position]);
            auto const last_observer = device_list_observer_group_of(rows.back());
            auto const erased_pair = device_list_pair_group_of(rows[position]);
            auto const last_pair = device_list_pair_group_of(rows.back());
            if (position + 1U != old_count)
            {
                rows[position] = std::move(rows.back());
            }
            rows.pop_back();
            store.device_list_observer_index.erase_swap(position, erased_observer, last_observer, old_count);
            store.device_list_pair_index.erase_swap(position, erased_pair, last_pair, old_count);
        }
    }

    // The part of a user ID after its first colon, which is the server name.
    [[nodiscard]] auto server_of_user(std::string_view user_id) -> std::string_view
    {
        auto const colon = user_id.find(':');
        return colon == std::string_view::npos ? std::string_view{} : user_id.substr(colon + 1U);
    }

    [[nodiscard]] auto invite_key_of(PersistentInvite const& invite) -> std::string
    {
        return composite_key({invite.room_id, invite.user_id});
    }

    // A local user's knock on a room elsewhere: the user is its own sender, and the record names the resident.
    [[nodiscard]] auto invite_is_knock(PersistentInvite const& invite) noexcept -> bool
    {
        return invite.sender_user_id == invite.user_id && !invite.resident_server.empty();
    }

    // An invite another server sent to a user of this one. Not one this server's own user sent, whoever received it:
    // an invite to a user elsewhere is recorded here too, and is this server's own to answer for (ADR-0619).
    [[nodiscard]] auto invite_is_remote(std::string_view local_server, PersistentInvite const& invite) -> bool
    {
        return !local_server.empty() && !invite_is_knock(invite) && server_of_user(invite.user_id) == local_server &&
               server_of_user(invite.sender_user_id) != local_server;
    }

    // What a record is charged to (ADR-0619): a user's knocks, a user's invites from other servers, or, as an empty
    // key, nothing at all.
    [[nodiscard]] auto invite_quota_group_of(std::string_view local_server, PersistentInvite const& invite)
        -> std::string
    {
        if (local_server.empty())
        {
            return {};
        }
        if (invite_is_knock(invite))
        {
            return composite_key({"knock", invite.user_id});
        }
        return invite_is_remote(local_server, invite) ? composite_key({"remote", invite.user_id}) : std::string{};
    }

    [[nodiscard]] auto invite_origin_group_of(std::string_view local_server, PersistentInvite const& invite)
        -> std::string
    {
        return invite_is_remote(local_server, invite) ? std::string{server_of_user(invite.sender_user_id)}
                                                      : std::string{};
    }

    [[nodiscard]] auto invite_bytes(PersistentInvite const& invite) noexcept -> std::uint64_t
    {
        auto bytes = static_cast<std::uint64_t>(invite.signed_event_json.size());
        for (auto const& entry : invite.invite_state_events_json)
        {
            bytes += entry.size();
        }
        return bytes;
    }

    auto sync_server_signing_key_index(PersistentStore& store) -> void
    {
        if (!store.server_signing_key_index.in_step(store.server_signing_keys.size()))
        {
            store.server_signing_key_index.rebuild(store.server_signing_keys,
                                                   [](PersistentServerSigningKey const& row) {
                                                       return row.server_name;
                                                   });
        }
    }

    // Appends a row and keeps the index in step. The caller holds `server_signing_keys_mutex`.
    auto append_server_signing_key(PersistentStore& store, PersistentServerSigningKey row) -> void
    {
        sync_server_signing_key_index(store);
        auto const server_name = row.server_name;
        store.server_signing_keys.push_back(std::move(row));
        store.server_signing_key_index.note_appended(store.server_signing_keys.size(), server_name);
    }

    // The position of the row for (server, key), through the index while it is in step. The caller holds the mutex.
    [[nodiscard]] auto find_server_signing_key_position(PersistentStore const& store, std::string_view server_name,
                                                        std::string_view key_id) -> std::optional<std::size_t>
    {
        auto const matches = [&](PersistentServerSigningKey const& row) {
            return row.server_name == server_name && row.key_id == key_id;
        };
        if (store.server_signing_key_index.in_step(store.server_signing_keys.size()))
        {
            auto found = std::optional<std::size_t>{};
            store.server_signing_key_index.for_each(std::string{server_name}, [&](std::size_t position) {
                if (matches(store.server_signing_keys[position]))
                {
                    found = position;
                    return false;
                }
                return true;
            });
            return found;
        }
        auto const it = std::ranges::find_if(store.server_signing_keys, matches);
        return it == store.server_signing_keys.end()
                   ? std::nullopt
                   : std::optional<std::size_t>{static_cast<std::size_t>(it - store.server_signing_keys.begin())};
    }

    // Adds (or, with `subtract`, removes) one record's bytes to the ledger of remote invites.
    auto charge_invite_bytes(PersistentStore& store, std::string_view origin, std::uint64_t bytes, bool subtract)
        -> void
    {
        if (subtract)
        {
            store.remote_invite_ledger.release(origin, bytes);
            return;
        }
        store.remote_invite_ledger.charge(origin, bytes);
    }

    [[nodiscard]] auto remote_invite_ledger_of(PersistentStore const& store) -> RemoteInviteLedger
    {
        auto ledger = RemoteInviteLedger{};
        for (auto const& invite : store.invites)
        {
            ledger.charge(invite_origin_group_of(store.local_server_name, invite), invite_bytes(invite));
        }
        return ledger;
    }

    auto rebuild_invite_byte_ledger(PersistentStore& store) -> void
    {
        store.remote_invite_ledger = remote_invite_ledger_of(store);
        store.invite_bytes_rows = store.invites.size();
    }

    // C04 (ADR-0707, ADR-0965): whether storing a record of `incoming_bytes` from `origin` would take that sending
    // server or its registered domain over the bytes one may hold in all, or all remote invites over the total. The
    // record it replaces (`held`) is not counted. A few lookups in the ledger; while the ledger is out of step (rows
    // just loaded) the rows are added up instead.
    [[nodiscard]] auto invite_bytes_over_shared_caps(PersistentStore const& store, PersistentInvite const* held,
                                                     std::string const& origin, std::uint64_t incoming_bytes) -> bool
    {
        auto const max_origin = store.max_remote_invite_bytes_per_origin;
        auto const max_domain = store.max_remote_invite_bytes_per_domain;
        auto const max_total = store.max_remote_invite_bytes_total;
        if ((max_origin == 0U && max_domain == 0U && max_total == 0U) || origin.empty())
        {
            return false;
        }
        auto counted = std::optional<RemoteInviteLedger>{};
        if (store.invite_bytes_rows != store.invites.size())
        {
            store.invite_rows_examined.add(store.invites.size());
            counted = remote_invite_ledger_of(store);
        }
        auto const& ledger = counted.has_value() ? *counted : store.remote_invite_ledger;
        auto const domain = core::destination_domain(origin);
        auto origin_held = ledger.servers_of(domain).bytes_of(origin);
        auto domain_held = ledger.domains().bytes_of(domain);
        auto total_held = ledger.total();
        if (held != nullptr)
        {
            // Empty for an invite of this server, which the ledger does not count.
            auto const held_origin = invite_origin_group_of(store.local_server_name, *held);
            auto const replaced = held_origin.empty() ? std::uint64_t{0U} : invite_bytes(*held);
            total_held -= std::min(total_held, replaced);
            domain_held -= core::destination_domain(held_origin) == domain ? std::min(domain_held, replaced) : 0U;
            origin_held -= held_origin == origin ? std::min(origin_held, replaced) : 0U;
        }
        return (max_origin > 0U && origin_held + incoming_bytes > max_origin) ||
               (max_domain > 0U && domain_held + incoming_bytes > max_domain) ||
               (max_total > 0U && total_held + incoming_bytes > max_total);
    }

    auto sync_invite_indexes(PersistentStore& store) -> void
    {
        auto const& local = store.local_server_name;
        auto const rows = store.invites.size();
        if (!store.invite_key_index.in_step(rows))
        {
            store.invite_key_index.rebuild(store.invites, invite_key_of);
        }
        if (!store.invite_quota_index.in_step(rows))
        {
            store.invite_quota_index.rebuild(store.invites, [&local](PersistentInvite const& invite) {
                return invite_quota_group_of(local, invite);
            });
        }
        if (!store.invite_origin_index.in_step(rows))
        {
            store.invite_origin_index.rebuild(store.invites, [&local](PersistentInvite const& invite) {
                return invite_origin_group_of(local, invite);
            });
        }
        if (store.invite_bytes_rows != rows)
        {
            rebuild_invite_byte_ledger(store);
        }
    }

    // The position of the (room, user) record, through the index while it is in step and by a scan otherwise.
    [[nodiscard]] auto find_invite_position(PersistentStore const& store, std::string_view room_id,
                                            std::string_view user_id) -> std::optional<std::size_t>
    {
        auto const matches = [&](PersistentInvite const& invite) {
            return invite.room_id == room_id && invite.user_id == user_id;
        };
        if (store.invite_key_index.in_step(store.invites.size()))
        {
            store.invite_rows_examined.add(1U);
            auto const position = store.invite_key_index.find(composite_key({room_id, user_id}));
            if (!position.has_value())
            {
                return std::nullopt;
            }
            if (*position < store.invites.size() && matches(store.invites[*position]))
            {
                return position;
            }
        }
        store.invite_rows_examined.add(store.invites.size());
        auto const found = std::ranges::find_if(store.invites, matches);
        return found == store.invites.end()
                   ? std::nullopt
                   : std::optional<std::size_t>{static_cast<std::size_t>(found - store.invites.begin())};
    }

    // Appends a record and keeps the three indexes in step.
    auto append_invite_row(PersistentStore& store, PersistentInvite invite) -> void
    {
        sync_invite_indexes(store);
        auto const key = invite_key_of(invite);
        auto const quota = invite_quota_group_of(store.local_server_name, invite);
        auto const origin = invite_origin_group_of(store.local_server_name, invite);
        store.invites.push_back(std::move(invite));
        store.invite_key_index.note_appended(store.invites.size(), key);
        store.invite_quota_index.note_appended(store.invites.size(), quota);
        store.invite_origin_index.note_appended(store.invites.size(), origin);
        charge_invite_bytes(store, origin, invite_bytes(store.invites.back()), false);
        store.invite_bytes_rows = store.invites.size();
    }

    // Erases a record by moving the last into its place, so `invites` has no meaningful order.
    auto erase_invite_row(PersistentStore& store, std::size_t position) -> void
    {
        sync_invite_indexes(store);
        auto const& local = store.local_server_name;
        auto const old_count = store.invites.size();
        auto const& erased = store.invites[position];
        auto const& last = store.invites.back();
        auto const erased_key = invite_key_of(erased);
        auto const last_key = invite_key_of(last);
        auto const erased_quota = invite_quota_group_of(local, erased);
        auto const last_quota = invite_quota_group_of(local, last);
        auto const erased_origin = invite_origin_group_of(local, erased);
        auto const last_origin = invite_origin_group_of(local, last);
        charge_invite_bytes(store, erased_origin, invite_bytes(erased), true);
        if (position + 1U != old_count)
        {
            store.invites[position] = std::move(store.invites.back());
        }
        store.invites.pop_back();
        store.invite_bytes_rows = store.invites.size();
        store.invite_key_index.erase_swap(position, erased_key, last_key, old_count);
        store.invite_quota_index.erase_swap(position, erased_quota, last_quota, old_count);
        store.invite_origin_index.erase_swap(position, erased_origin, last_origin, old_count);
    }

    // Replaces the record at `position`. A sender that changes can change what the record is charged to, and a row's
    // group is fixed while it is indexed, so such a record is moved instead.
    auto replace_invite_row(PersistentStore& store, std::size_t position, PersistentInvite invite) -> void
    {
        sync_invite_indexes(store);
        auto const& local = store.local_server_name;
        auto const& held = store.invites[position];
        if (invite_quota_group_of(local, held) == invite_quota_group_of(local, invite) &&
            invite_origin_group_of(local, held) == invite_origin_group_of(local, invite))
        {
            auto const origin = invite_origin_group_of(local, held);
            charge_invite_bytes(store, origin, invite_bytes(held), true);
            charge_invite_bytes(store, origin, invite_bytes(invite), false);
            store.invites[position] = std::move(invite);
            return;
        }
        erase_invite_row(store, position);
        append_invite_row(store, std::move(invite));
    }

} // namespace

namespace
{

    // Run-3 C22 (ADR-0673): the digest of a backup version's sessions, kept beside `key_backup_sessions`.
    [[nodiscard]] auto backup_digest_key(std::string_view user_id, std::string_view version) -> std::string
    {
        return composite_key({user_id, version});
    }

    // The BLAKE2b hash of one session, as four limbs. The room and session IDs are length-prefixed so no two
    // sessions hash the same pieces. A libsodium failure (it does not happen in practice) gives the zero hash.
    [[nodiscard]] auto backup_session_limbs(PersistentKeyBackupSession const& session) -> std::array<std::uint64_t, 4U>
    {
        auto limbs = std::array<std::uint64_t, 4U>{};
        auto const room_length = std::to_string(session.room_id.size());
        auto const session_length = std::to_string(session.session_id.size());
        auto const pieces = std::array<std::string_view, 7U>{
            room_length, ":", session.room_id, session_length, ":", session.session_id, session.json};
        auto const hash = crypto::generic_hash_bytes(pieces);
        if (hash.has_value() && hash->size() >= sizeof(limbs))
        {
            std::memcpy(limbs.data(), hash->data(), sizeof(limbs));
        }
        return limbs;
    }

    auto digest_add(KeyBackupDigest& digest, PersistentKeyBackupSession const& session) -> void
    {
        auto const limbs = backup_session_limbs(session);
        for (auto index = std::size_t{0U}; index < limbs.size(); ++index)
        {
            digest.sum[index] += limbs[index];
        }
        ++digest.count;
        digest.bytes += key_backup_session_bytes(session);
    }

    auto digest_remove(KeyBackupDigest& digest, PersistentKeyBackupSession const& session) -> void
    {
        auto const limbs = backup_session_limbs(session);
        for (auto index = std::size_t{0U}; index < limbs.size(); ++index)
        {
            digest.sum[index] -= limbs[index];
        }
        --digest.count;
        digest.bytes -= key_backup_session_bytes(session);
    }

    // The digest of a version computed from its rows (through the version index while it is in step).
    [[nodiscard]] auto recompute_backup_digest(PersistentStore const& store, std::string_view user_id,
                                               std::string_view version) -> KeyBackupDigest
    {
        auto digest = KeyBackupDigest{};
        for (auto const position : positions_in_group(store.key_backup_version_session_index, store.key_backup_sessions,
                                                      composite_key({user_id, version}), backup_session_group_of,
                                                      store.key_backup_rows_examined))
        {
            digest_add(digest, store.key_backup_sessions[position]);
        }
        return digest;
    }

    // The digest of a version for a reader: the stored one while its count is the version's session count, else
    // computed from the rows, without storing the result (ADR-0673).
    [[nodiscard]] auto read_backup_digest(PersistentStore const& store, std::string_view user_id,
                                          std::string_view version) -> KeyBackupDigest
    {
        auto const key = backup_digest_key(user_id, version);
        auto const stored = store.key_backup_digests.find(key);
        if (store.key_backup_version_session_index.in_step(store.key_backup_sessions.size()) &&
            stored != store.key_backup_digests.end() &&
            stored->second.count == store.key_backup_version_session_index.count(key))
        {
            return stored->second;
        }
        return recompute_backup_digest(store, user_id, version);
    }

    // The stored digest of a version, healed first when it is not in step with the rows. Called by a writer BEFORE it
    // changes the version's rows, so the delta it then applies starts from the right value.
    [[nodiscard]] auto ensure_backup_digest(PersistentStore& store, std::string_view user_id, std::string_view version)
        -> KeyBackupDigest&
    {
        auto const key = backup_digest_key(user_id, version);
        auto& digest = store.key_backup_digests[key];
        auto const indexed = store.key_backup_version_session_index.in_step(store.key_backup_sessions.size());
        if (!indexed || digest.count != store.key_backup_version_session_index.count(key))
        {
            digest = recompute_backup_digest(store, user_id, version);
        }
        return digest;
    }

    auto rebuild_key_backup_digests(PersistentStore& store) -> void
    {
        store.key_backup_digests.clear();
        for (auto const& session : store.key_backup_sessions)
        {
            digest_add(store.key_backup_digests[backup_digest_key(session.user_id, session.version)], session);
        }
    }

} // namespace

auto key_backup_session_bytes(PersistentKeyBackupSession const& session) noexcept -> std::uint64_t
{
    return canonicaljson::json_string_bytes(session.room_id) + canonicaljson::json_string_bytes(session.session_id) +
           session.json.size();
}

auto rebuild_key_indexes(PersistentStore& store) -> void
{
    store.user_index.rebuild(store.users, user_key_of);
    store.device_user_index.rebuild(store.devices, device_group_of);
    store.device_key_user_index.rebuild(store.device_keys, device_key_group_of);
    store.one_time_key_device_index.rebuild(store.one_time_keys, one_time_key_group_of);
    store.fallback_key_device_index.rebuild(store.fallback_keys, fallback_key_group_of);
    store.cross_signing_key_user_index.rebuild(store.cross_signing_keys, cross_signing_key_group_of);
    store.key_backup_session_index.rebuild(store.key_backup_sessions, backup_session_key_of);
    store.key_backup_version_session_index.rebuild(store.key_backup_sessions, backup_session_group_of);
    rebuild_key_backup_digests(store);
    store.key_backup_user_version_index.rebuild(store.key_backup_versions, backup_version_group_of);
    store.to_device_recipient_index.rebuild(store.to_device_messages, to_device_recipient_group_of);
    store.to_device_user_index.rebuild(store.to_device_messages, to_device_user_group_of);
    store.receipt_room_index.rebuild(store.receipts, receipt_room_group_of);
    store.receipt_user_room_index.rebuild(store.receipts, receipt_user_room_group_of);
    store.receipt_key_index.rebuild(store.receipts, receipt_key_of);
    rebuild_receipt_order_index(store);
    store.device_list_observer_index.rebuild(store.device_list_changes, device_list_observer_group_of);
    store.device_list_pair_index.rebuild(store.device_list_changes, device_list_pair_group_of);
    store.filter_user_index.rebuild(store.filters, filter_user_group_of);
    store.presence_user_index.rebuild(store.presence_states, presence_user_key_of);
    rebuild_invite_indexes(store);
}

[[nodiscard]] auto find_user_row(PersistentStore const& store, std::string_view user_id) -> PersistentUser const*
{
    if (store.user_index.in_step(store.users.size()))
    {
        store.user_rows_examined.add(1U);
        auto const position = store.user_index.find(std::string{user_id});
        if (!position.has_value())
        {
            return nullptr;
        }
        if (*position < store.users.size() && store.users[*position].user_id == user_id)
        {
            return &store.users[*position];
        }
    }
    store.user_rows_examined.add(store.users.size());
    auto const found = std::ranges::find_if(store.users, [user_id](PersistentUser const& user) {
        return user.user_id == user_id;
    });
    return found == store.users.end() ? nullptr : &*found;
}

auto for_each_user_device(PersistentStore const& store, std::string_view user_id,
                          std::function<bool(PersistentDevice const&)> const& visit) -> void
{
    auto const matches = [user_id](PersistentDevice const& device) {
        return device.user_id == user_id;
    };
    if (auto const positions = indexed_positions(store.device_user_index, store.devices, std::string{user_id}, matches);
        positions.has_value())
    {
        for (auto const position : *positions)
        {
            store.device_table_rows_examined.add(1U);
            if (!visit(store.devices[position]))
            {
                return;
            }
        }
        return;
    }
    store.device_table_rows_examined.add(store.devices.size());
    for (auto const& device : store.devices)
    {
        if (matches(device) && !visit(device))
        {
            return;
        }
    }
}

auto has_user_device(PersistentStore const& store, std::string_view user_id, std::string_view device_id) -> bool
{
    auto found = false;
    for_each_user_device(store, user_id, [&found, device_id](PersistentDevice const& device) {
        found = device.device_id == device_id;
        return !found;
    });
    return found;
}

auto for_each_user_cross_signing_key(PersistentStore const& store, std::string_view user_id,
                                     std::function<bool(PersistentCrossSigningKey const&)> const& visit) -> void
{
    for (auto const position :
         positions_in_group(store.cross_signing_key_user_index, store.cross_signing_keys, std::string{user_id},
                            cross_signing_key_group_of, store.key_rows_examined))
    {
        if (!visit(store.cross_signing_keys[position]))
        {
            return;
        }
    }
}

auto for_each_device_one_time_key(PersistentStore const& store, std::string_view user_id, std::string_view device_id,
                                  std::function<void(PersistentOneTimeKey const&)> const& visit) -> void
{
    for (auto const position :
         positions_in_group(store.one_time_key_device_index, store.one_time_keys, composite_key({user_id, device_id}),
                            one_time_key_group_of, store.key_rows_examined))
    {
        visit(store.one_time_keys[position]);
    }
}

auto for_each_device_fallback_key(PersistentStore const& store, std::string_view user_id, std::string_view device_id,
                                  std::function<void(PersistentFallbackKey const&)> const& visit) -> void
{
    for (auto const position :
         positions_in_group(store.fallback_key_device_index, store.fallback_keys, composite_key({user_id, device_id}),
                            fallback_key_group_of, store.key_rows_examined))
    {
        visit(store.fallback_keys[position]);
    }
}

auto for_each_user_device_key(PersistentStore const& store, std::string_view user_id,
                              std::function<bool(PersistentDeviceKey const&)> const& visit) -> void
{
    auto const matches = [user_id](PersistentDeviceKey const& key) {
        return key.user_id == user_id;
    };
    if (auto const positions =
            indexed_positions(store.device_key_user_index, store.device_keys, std::string{user_id}, matches);
        positions.has_value())
    {
        for (auto const position : *positions)
        {
            store.device_table_rows_examined.add(1U);
            if (!visit(store.device_keys[position]))
            {
                return;
            }
        }
        return;
    }
    store.device_table_rows_examined.add(store.device_keys.size());
    for (auto const& key : store.device_keys)
    {
        if (matches(key) && !visit(key))
        {
            return;
        }
    }
}

namespace
{

    // The position of the user's membership row in the room, through the (room, user) index while it is in step.
    [[nodiscard]] auto find_membership_position(PersistentStore const& store, std::string_view room_id,
                                                std::string_view user_id) -> std::optional<std::size_t>
    {
        if (store.membership_key_index.in_step(store.memberships.size()))
        {
            store.membership_rows_examined.add(1U);
            auto const position = store.membership_key_index.find(composite_key({room_id, user_id}));
            if (!position.has_value())
            {
                return std::nullopt;
            }
            if (*position < store.memberships.size() && store.memberships[*position].room_id == room_id &&
                store.memberships[*position].user_id == user_id)
            {
                return position;
            }
        }
        store.membership_rows_examined.add(store.memberships.size());
        for (auto position = std::size_t{0U}; position < store.memberships.size(); ++position)
        {
            if (store.memberships[position].room_id == room_id && store.memberships[position].user_id == user_id)
            {
                return position;
            }
        }
        return std::nullopt;
    }

} // namespace

auto find_membership_row(PersistentStore const& store, std::string_view room_id, std::string_view user_id)
    -> PersistentMembership const*
{
    auto const position = find_membership_position(store, room_id, user_id);
    return position.has_value() ? &store.memberships[*position] : nullptr;
}

auto has_room_membership_row(PersistentStore const& store, std::string_view room_id) -> bool
{
    if (store.membership_indexed_rows == store.memberships.size())
    {
        store.membership_rows_examined.add(1U);
        auto const entry = store.membership_room_index.find(std::string{room_id});
        if (entry == store.membership_room_index.end() || entry->second.empty())
        {
            return false;
        }
        auto const first = entry->second.front();
        if (first < store.memberships.size() && store.memberships[first].room_id == room_id)
        {
            return true;
        }
    }
    store.membership_rows_examined.add(store.memberships.size());
    return std::ranges::any_of(store.memberships, [room_id](PersistentMembership const& membership) {
        return membership.room_id == room_id;
    });
}

[[nodiscard]] auto store_user(PersistentStore& store, PersistentUser user) -> bool
{
    sync_user_index(store);
    if (find_user_row(store, user.user_id) != nullptr)
    {
        return false;
    }
    // Columns are named explicitly rather than relying on a bare VALUES list:
    // positional inserts silently break the moment the table gains a column.
    if (!record_and_persist(store,
                            record_statement("insert_user",
                                             "INSERT INTO users (user_id, password_hash, locked, suspended, admin, "
                                             "deactivated) VALUES ($1, $2, $3, $4, $5, $6)",
                                             {
                                                 {user.user_id,                        false},
                                                 {user.password_hash,                  true },
                                                 {user.locked ? "true" : "false",      false},
                                                 {user.suspended ? "true" : "false",   false},
                                                 {user.admin ? "true" : "false",       false},
                                                 {user.deactivated ? "true" : "false", false}
    })))
    {
        return false;
    }
    store.users.push_back(std::move(user));
    store.user_index.note_appended(store.users.size(), store.users.back().user_id);
    return true;
}

[[nodiscard]] auto store_user_with_profile(PersistentStore& store, PersistentUser user, PersistentProfile profile)
    -> bool
{
    sync_user_index(store);
    if (profile.user_id.empty() || profile.user_id != user.user_id || find_user_row(store, user.user_id) != nullptr)
    {
        return false;
    }
    auto statements = std::vector<PreparedStatement>{};
    statements.push_back(record_statement(
        "insert_user",
        "INSERT INTO users (user_id, password_hash, locked, suspended, admin, deactivated) VALUES ($1, $2, $3, $4, "
        "$5, $6)",
        {
            {user.user_id,                        false},
            {user.password_hash,                  true },
            {user.locked ? "true" : "false",      false},
            {user.suspended ? "true" : "false",   false},
            {user.admin ? "true" : "false",       false},
            {user.deactivated ? "true" : "false", false}
    }));
    statements.push_back(record_statement(
        "upsert_profile",
        "INSERT INTO profiles (user_id, displayname, avatar_url) VALUES ($1, $2, $3) "
        "ON CONFLICT (user_id) DO UPDATE SET displayname = $2, avatar_url = $3",
        {public_value(profile.user_id), public_value(profile.displayname), public_value(profile.avatar_url)}));
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    store.users.push_back(std::move(user));
    store.user_index.note_appended(store.users.size(), store.users.back().user_id);
    auto const existing = std::ranges::find_if(store.profiles, [&profile](PersistentProfile const& p) {
        return p.user_id == profile.user_id;
    });
    if (existing != store.profiles.end())
    {
        *existing = std::move(profile);
    }
    else
    {
        store.profiles.push_back(std::move(profile));
    }
    return true;
}

[[nodiscard]] auto revoke_device_credentials(PersistentStore& store, std::string_view access_token_hash,
                                             std::string_view user_id, std::string_view device_id) -> bool
{
    auto statements = std::vector<PreparedStatement>{};
    statements.push_back(record_statement("revoke_access_token",
                                          "UPDATE access_tokens SET revoked = $1 WHERE token_hash = $2",
                                          {
                                              {"true",                         false},
                                              {std::string{access_token_hash}, true }
    }));
    statements.push_back(
        record_statement("revoke_device_refresh_tokens",
                         "UPDATE refresh_tokens SET revoked = $1 WHERE user_id = $2 AND "
                         "device_id = $3",
                         {
                             {"true",                 false},
                             {std::string{user_id},   false},
                             {std::string{device_id}, false}
    }));
    statements.push_back(
        record_statement("revoke_device_access_tokens",
                         "UPDATE access_tokens SET revoked = $1 WHERE user_id = $2 AND "
                         "device_id = $3",
                         {
                             {"true",                 false},
                             {std::string{user_id},   false},
                             {std::string{device_id}, false}
    }));
    // No credential of the device is left, so its OAuth session row goes in the same transaction (ADR-0808).
    statements.push_back(delete_oauth_session_of_device_statement(user_id, device_id));
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    std::ignore = store.access_tokens.revoke_hash(access_token_hash);
    std::ignore = store.access_tokens.revoke_for_device(user_id, device_id);
    std::ignore = store.refresh_tokens.revoke_for_device(user_id, device_id);
    std::ignore = store.oauth.erase_session(user_id, device_id);
    return true;
}

[[nodiscard]] auto update_user_password(PersistentStore& store, std::string_view user_id, std::string_view new_hash)
    -> bool
{
    auto const it = std::ranges::find_if(store.users, [user_id](PersistentUser const& u) {
        return u.user_id == user_id;
    });
    if (it == store.users.end())
    {
        return false;
    }
    auto const statement =
        record_statement("update_user_password", "UPDATE users SET password_hash = $2 WHERE user_id = $1",
                         {public_value(user_id), sensitive_value(new_hash)});
    if (!record_and_persist(store, statement))
    {
        return false;
    }
    it->password_hash = std::string{new_hash};
    return true;
}

[[nodiscard]] auto set_user_deactivated(PersistentStore& store, std::string_view user_id) -> bool
{
    auto const it = std::ranges::find_if(store.users, [user_id](PersistentUser const& u) {
        return u.user_id == user_id;
    });
    if (it == store.users.end())
    {
        return false;
    }
    auto const statement = record_statement(
        "update_user_deactivated", "UPDATE users SET deactivated = 'true' WHERE user_id = $1", {public_value(user_id)});
    if (!record_and_persist(store, statement))
    {
        return false;
    }
    it->deactivated = true;
    return true;
}

[[nodiscard]] auto set_user_account_state(PersistentStore& store, std::string_view user_id, bool suspended, bool locked)
    -> bool
{
    auto const it = std::ranges::find_if(store.users, [user_id](PersistentUser const& u) {
        return u.user_id == user_id;
    });
    if (it == store.users.end())
    {
        return false;
    }
    auto const statement = record_statement(
        "update_user_account_state", "UPDATE users SET suspended = $2, locked = $3 WHERE user_id = $1",
        {public_value(user_id), public_value(suspended ? "true" : "false"), public_value(locked ? "true" : "false")});
    if (!record_and_persist(store, statement))
    {
        return false;
    }
    it->suspended = suspended;
    it->locked = locked;
    return true;
}

namespace
{
    // The audit row of a state change that commits with it: bounded as `append_audit_event` bounds it and stamped, so
    // the statement and the in-memory copy agree.
    [[nodiscard]] auto stamped_audit_event(PersistentAuditEvent audit) -> PersistentAuditEvent
    {
        audit.actor = observability::bounded_utf8(audit.actor, observability::max_audit_field_bytes);
        audit.target = observability::bounded_utf8(audit.target, observability::max_audit_field_bytes);
        audit.reason = observability::bounded_utf8(audit.reason, observability::max_audit_field_bytes);
        if (audit.created_at_ms == 0U)
        {
            audit.created_at_ms = current_epoch_ms();
        }
        return audit;
    }

    [[nodiscard]] auto audit_insert_statement(std::string name, PersistentAuditEvent const& audit) -> PreparedStatement
    {
        return record_statement(std::move(name),
                                "INSERT INTO audit_log (category, event_type, actor, target, reason, created_at_ms) "
                                "VALUES ($1, $2, $3, $4, $5, $6)",
                                {public_value(audit.category), public_value(audit.event_type),
                                 public_value(audit.actor), public_value(audit.target), public_value(audit.reason),
                                 public_value(std::to_string(audit.created_at_ms))});
    }
} // namespace

auto stamped_audit_row(PersistentAuditEvent audit) -> PersistentAuditEvent
{
    return stamped_audit_event(std::move(audit));
}

auto audit_row_insert_statement(std::string name, PersistentAuditEvent const& audit) -> PreparedStatement
{
    return audit_insert_statement(std::move(name), audit);
}

[[nodiscard]] auto commit_user_account_state_with_audit(PersistentStore& store, std::string_view user_id,
                                                        bool suspended, bool locked, PersistentAuditEvent audit) -> bool
{
    auto const it = std::ranges::find_if(store.users, [user_id](PersistentUser const& u) {
        return u.user_id == user_id;
    });
    if (it == store.users.end())
    {
        return false;
    }
    audit = stamped_audit_event(std::move(audit));
    auto const statements = std::vector<PreparedStatement>{
        record_statement("update_user_account_state", "UPDATE users SET suspended = $2, locked = $3 WHERE user_id = $1",
                         {public_value(user_id), public_value(suspended ? "true" : "false"),
                          public_value(locked ? "true" : "false")}),
        audit_insert_statement("moderate_user_audit", audit)};
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    it->suspended = suspended;
    it->locked = locked;
    remember_audit_event(store, std::move(audit));
    return true;
}

[[nodiscard]] auto commit_admin_totp_enrolment_with_audit(PersistentStore& store, PersistentAdminTotpSecret row,
                                                          PersistentAuditEvent audit) -> bool
{
    auto const storable = [](std::string_view text) {
        return !text.empty() && text.size() <= max_admin_totp_field_bytes && text.find('\0') == std::string_view::npos;
    };
    if (!storable(row.user_id) || !storable(row.sealed_secret))
    {
        return false;
    }
    audit = stamped_audit_event(std::move(audit));
    auto const statements = std::vector<PreparedStatement>{
        record_statement("delete_admin_totp_secret_before_enrolment",
                         "DELETE FROM admin_totp_secrets WHERE user_id = $1", {public_value(row.user_id)}),
        record_statement("insert_admin_totp_secret",
                         "INSERT INTO admin_totp_secrets (user_id, sealed_secret, last_used_step, enrolled_at_ms) "
                         "VALUES ($1, $2, $3, $4)",
                         {public_value(row.user_id), sensitive_value(row.sealed_secret),
                          public_value(std::to_string(row.last_used_step)),
                          public_value(std::to_string(row.enrolled_at_ms))}),
        audit_insert_statement("admin_totp_enrolment_audit", audit)};
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    auto user_id = row.user_id;
    store.admin_totp_secrets.insert_or_assign(std::move(user_id), std::move(row));
    remember_audit_event(store, std::move(audit));
    return true;
}

[[nodiscard]] auto commit_admin_totp_step_with_audit(PersistentStore& store, std::string_view user_id,
                                                     std::uint64_t step, PersistentAuditEvent audit) -> bool
{
    auto const found = store.admin_totp_secrets.find(user_id);
    if (found == store.admin_totp_secrets.end() || step <= found->second.last_used_step)
    {
        return false;
    }
    audit = stamped_audit_event(std::move(audit));
    auto const statements = std::vector<PreparedStatement>{
        record_statement("update_admin_totp_last_used_step",
                         "UPDATE admin_totp_secrets SET last_used_step = $2 WHERE user_id = $1",
                         {public_value(user_id), public_value(std::to_string(step))}),
        audit_insert_statement("admin_totp_step_audit", audit)};
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    found->second.last_used_step = step;
    remember_audit_event(store, std::move(audit));
    return true;
}

[[nodiscard]] auto delete_admin_totp_secret(PersistentStore& store, std::string_view user_id) -> bool
{
    auto const statement = record_statement("delete_admin_totp_secret",
                                            "DELETE FROM admin_totp_secrets WHERE user_id = $1", {public_value(user_id)});
    if (!commit_persistent_transaction(store, {statement}))
    {
        return false;
    }
    if (auto const found = store.admin_totp_secrets.find(user_id); found != store.admin_totp_secrets.end())
    {
        store.admin_totp_secrets.erase(found);
    }
    return true;
}

[[nodiscard]] auto commit_user_deactivation_with_audit(PersistentStore& store, std::string_view user_id,
                                                       PersistentAuditEvent audit) -> bool
{
    auto const it = std::ranges::find_if(store.users, [user_id](PersistentUser const& u) {
        return u.user_id == user_id;
    });
    if (it == store.users.end())
    {
        return false;
    }
    audit = stamped_audit_event(std::move(audit));
    auto const statements = std::vector<PreparedStatement>{
        record_statement("update_user_deactivated", "UPDATE users SET deactivated = 'true' WHERE user_id = $1",
                         {public_value(user_id)}),
        // G3 (ADR-0887): a deactivated account holds no administrator second factor. The secret goes in the same
        // transaction, so no committed deactivation leaves it behind.
        record_statement("delete_admin_totp_secret_on_deactivation",
                         "DELETE FROM admin_totp_secrets WHERE user_id = $1", {public_value(user_id)}),
        audit_insert_statement("deactivate_user_audit", audit)};
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    it->deactivated = true;
    if (auto const found = store.admin_totp_secrets.find(user_id); found != store.admin_totp_secrets.end())
    {
        store.admin_totp_secrets.erase(found);
    }
    remember_audit_event(store, std::move(audit));
    return true;
}

namespace
{

    // The row inserts every device and token writer shares (ADR-0590, ADR-0792): one text for each statement, whether
    // it is committed alone or in the caller's one transaction.

    [[nodiscard]] auto insert_device_statement(PersistentDevice const& device) -> PreparedStatement
    {
        return record_statement("insert_device", "INSERT INTO devices VALUES ($1, $2, $3)",
                                {
                                    {device.user_id,      false},
                                    {device.device_id,    false},
                                    {device.display_name, false}
        });
    }

    [[nodiscard]] auto insert_access_token_statement(PersistentAccessToken const& token) -> PreparedStatement
    {
        return record_statement("insert_access_token", "INSERT INTO access_tokens VALUES ($1, $2, $3, $4, $5, $6)",
                                {
                                    {token.user_id,                     false},
                                    {token.device_id,                   false},
                                    {token.token_hash,                  true },
                                    {token.revoked ? "true" : "false",  false},
                                    {expires_at_text(token.expires_at), false},
                                    {token.predecessor_refresh_hash,    true }
        });
    }

    [[nodiscard]] auto insert_refresh_token_statement(PersistentRefreshToken const& token) -> PreparedStatement
    {
        return record_statement("insert_refresh_token",
                                "INSERT INTO refresh_tokens VALUES ($1, $2, $3, $4, $5, $6, $7)",
                                {
                                    {token.token_hash, true},
                                    {token.user_id, false},
                                    {token.device_id, false},
                                    {token.revoked ? "true" : "false", false},
                                    {expires_at_text(token.expires_at), false},
                                    {token.predecessor_hash, true},
                                    {std::to_string(std::max<std::int64_t>(token.issued_at_ms, 0)), false}
        });
    }

} // namespace

[[nodiscard]] auto store_device(PersistentStore& store, PersistentDevice device) -> bool
{
    if (device_exists(store, device))
    {
        return false;
    }
    if (!record_and_persist(store, insert_device_statement(device)))
    {
        return false;
    }
    sync_device_index(store);
    store.devices.push_back(std::move(device));
    store.device_user_index.note_appended(store.devices.size(), store.devices.back().user_id);
    return true;
}

[[nodiscard]] auto store_access_token(PersistentStore& store, PersistentAccessToken token) -> bool
{
    if (!token_is_hash(token.token_hash))
    {
        return false;
    }
    if (access_token_exists(store, token.token_hash))
    {
        return false;
    }
    if (!record_and_persist(store, insert_access_token_statement(token)))
    {
        return false;
    }
    std::ignore = store.access_tokens.insert(std::move(token));
    return true;
}

[[nodiscard]] auto store_refresh_token(PersistentStore& store, PersistentRefreshToken token) -> bool
{
    if (!token_is_hash(token.token_hash) || refresh_token_exists(store, token.token_hash))
    {
        return false;
    }
    if (!record_and_persist(store, insert_refresh_token_statement(token)))
    {
        return false;
    }
    std::ignore = store.refresh_tokens.insert(std::move(token));
    return true;
}

namespace
{

    // The deletes a login and an OAuth 2.0 grant share (ADR-0590, ADR-0792), as statements for the caller's one
    // transaction, and their memory half after it committed.

    // DELETE, not revoke (ADR-0590): a revoked refresh row that is presented counts as reuse and ends the device's
    // session, so a stale client holding the old refresh token would end the login that replaced it. The device's
    // OAuth session row goes too (ADR-0792): whatever replaces the credentials decides what kind of device it is.
    auto append_device_credential_deletes(std::vector<PreparedStatement>& statements, std::string_view user_id,
                                          std::string_view device_id) -> void
    {
        statements.push_back(record_statement("delete_device_access_tokens",
                                              "DELETE FROM access_tokens WHERE user_id = $1 AND device_id = $2",
                                              {
                                                  {std::string{user_id},   false},
                                                  {std::string{device_id}, false}
        }));
        statements.push_back(record_statement("delete_device_refresh_tokens",
                                              "DELETE FROM refresh_tokens WHERE user_id = $1 AND device_id = $2",
                                              {
                                                  {std::string{user_id},   false},
                                                  {std::string{device_id}, false}
        }));
        statements.push_back(delete_oauth_session_of_device_statement(user_id, device_id));
    }

    // The memory half of append_device_credential_deletes, after the commit.
    auto forget_device_credentials(PersistentStore& store, std::string_view user_id, std::string_view device_id) -> void
    {
        std::ignore = store.access_tokens.erase_for_device(user_id, device_id);
        std::ignore = store.refresh_tokens.erase_for_device(user_id, device_id);
        std::ignore = store.oauth.erase_session(user_id, device_id);
    }

    auto remember_device(PersistentStore& store, PersistentDevice device) -> void
    {
        sync_device_index(store);
        store.devices.push_back(std::move(device));
        store.device_user_index.note_appended(store.devices.size(), store.devices.back().user_id);
    }

} // namespace

[[nodiscard]] auto store_device_and_access_token(PersistentStore& store, std::optional<PersistentDevice> device,
                                                 PersistentAccessToken token, bool replace_device_credentials) -> bool
{
    if (!token_is_hash(token.token_hash) || access_token_exists(store, token.token_hash))
    {
        return false;
    }
    auto statements = std::vector<PreparedStatement>{};
    if (device.has_value())
    {
        if (device_exists(store, *device))
        {
            return false;
        }
        statements.push_back(insert_device_statement(*device));
    }
    if (replace_device_credentials)
    {
        append_device_credential_deletes(statements, token.user_id, token.device_id);
    }
    statements.push_back(insert_access_token_statement(token));
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    // Memory changes only after the commit.
    if (replace_device_credentials)
    {
        forget_device_credentials(store, token.user_id, token.device_id);
    }
    if (device.has_value())
    {
        remember_device(store, std::move(*device));
    }
    std::ignore = store.access_tokens.insert(std::move(token));
    return true;
}

[[nodiscard]] auto store_oauth_grant(PersistentStore& store, std::optional<PersistentDevice> device,
                                     PersistentAccessToken access, PersistentRefreshToken refresh,
                                     PersistentOAuthSession session, PersistentAuditEvent audit) -> bool
{
    if (!token_is_hash(access.token_hash) || !token_is_hash(refresh.token_hash) || access.user_id != refresh.user_id ||
        access.device_id != refresh.device_id || session.user_id != access.user_id ||
        session.device_id != access.device_id || access_token_exists(store, access.token_hash) ||
        refresh_token_exists(store, refresh.token_hash))
    {
        return false;
    }
    if (device.has_value() &&
        (device->user_id != access.user_id || device->device_id != access.device_id || device_exists(store, *device)))
    {
        return false;
    }
    auto session_insert = prepare_oauth_session_insert(store, session, true);
    if (!session_insert.has_value())
    {
        return false;
    }
    audit = stamped_audit_event(std::move(audit));
    auto statements = std::vector<PreparedStatement>{};
    statements.reserve(8U);
    if (device.has_value())
    {
        statements.push_back(insert_device_statement(*device));
    }
    append_device_credential_deletes(statements, access.user_id, access.device_id);
    statements.push_back(insert_access_token_statement(access));
    statements.push_back(insert_refresh_token_statement(refresh));
    statements.push_back(std::move(*session_insert));
    statements.push_back(audit_insert_statement("oauth_grant_audit", audit));
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    // Memory changes only after the commit, in the order of the statements.
    forget_device_credentials(store, access.user_id, access.device_id);
    if (device.has_value())
    {
        remember_device(store, std::move(*device));
    }
    std::ignore = store.access_tokens.insert(std::move(access));
    std::ignore = store.refresh_tokens.insert(std::move(refresh));
    std::ignore = remember_oauth_session(store, std::move(session));
    remember_audit_event(store, std::move(audit));
    return true;
}

[[nodiscard]] auto rotate_device_credentials(PersistentStore& store, PersistentAccessToken access,
                                             PersistentRefreshToken refresh,
                                             std::span<std::string const> evicted_refresh_hashes) -> bool
{
    if (!token_is_hash(access.token_hash) || !token_is_hash(refresh.token_hash) || access.user_id != refresh.user_id ||
        access.device_id != refresh.device_id || store.access_tokens.contains(access.token_hash) ||
        store.refresh_tokens.contains(refresh.token_hash))
    {
        return false;
    }
    // Only a retired row may be evicted (ADR-0590): an unrevoked row is a live credential.
    for (auto const& hash : evicted_refresh_hashes)
    {
        auto const* row = store.refresh_tokens.find(hash);
        if (row == nullptr || !row->revoked)
        {
            return false;
        }
    }
    auto statements = std::vector<PreparedStatement>{};
    statements.reserve(evicted_refresh_hashes.size() + 3U);
    statements.push_back(record_statement("delete_device_access_tokens",
                                          "DELETE FROM access_tokens WHERE user_id = $1 AND device_id = $2",
                                          {
                                              {access.user_id,   false},
                                              {access.device_id, false}
    }));
    statements.push_back(insert_access_token_statement(access));
    statements.push_back(insert_refresh_token_statement(refresh));
    for (auto const& hash : evicted_refresh_hashes)
    {
        // The `revoked` condition is a second guard: the statement can never delete a live row.
        statements.push_back(record_statement("delete_evicted_refresh_token",
                                              "DELETE FROM refresh_tokens WHERE token_hash = $1 AND revoked = $2",
                                              {
                                                  {hash,   true },
                                                  {"true", false}
        }));
    }
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    std::ignore = store.access_tokens.erase_for_device(access.user_id, access.device_id);
    for (auto const& hash : evicted_refresh_hashes)
    {
        std::ignore = store.refresh_tokens.erase(hash);
    }
    std::ignore = store.access_tokens.insert(std::move(access));
    std::ignore = store.refresh_tokens.insert(std::move(refresh));
    return true;
}

[[nodiscard]] auto revoke_access_token(PersistentStore& store, std::string_view token_hash) -> std::size_t
{
    if (!record_and_persist(store, record_statement("revoke_access_token",
                                                    "UPDATE access_tokens SET revoked = $1 WHERE token_hash = $2",
                                                    {
                                                        {"true",                  false},
                                                        {std::string{token_hash}, true }
    })))
    {
        return 0U;
    }
    return store.access_tokens.revoke_hash(token_hash);
}

[[nodiscard]] auto revoke_refresh_token(PersistentStore& store, std::string_view token_hash) -> std::size_t
{
    if (!record_and_persist(store, record_statement("revoke_refresh_token",
                                                    "UPDATE refresh_tokens SET revoked = $1 WHERE token_hash = $2",
                                                    {
                                                        {"true",                  false},
                                                        {std::string{token_hash}, true }
    })))
    {
        return 0U;
    }
    return store.refresh_tokens.revoke_hash(token_hash);
}

[[nodiscard]] auto revoke_access_tokens_for_user(PersistentStore& store, std::string_view user_id) -> std::size_t
{
    if (!record_and_persist(store, record_statement("revoke_user_access_tokens",
                                                    "UPDATE access_tokens SET revoked = $1 WHERE user_id = $2",
                                                    {
                                                        {"true",               false},
                                                        {std::string{user_id}, false}
    })))
    {
        return 0U;
    }
    return store.access_tokens.revoke_for_user(user_id);
}

[[nodiscard]] auto revoke_access_tokens_for_device(PersistentStore& store, std::string_view user_id,
                                                   std::string_view device_id) -> std::size_t
{
    if (!record_and_persist(
            store,
            record_statement("revoke_device_access_tokens",
                             "UPDATE access_tokens SET revoked = $1 WHERE user_id = $2 AND "
                             "device_id = $3",
                             {
                                 {"true",                 false},
                                 {std::string{user_id},   false},
                                 {std::string{device_id}, false}
    })))
    {
        return 0U;
    }
    return store.access_tokens.revoke_for_device(user_id, device_id);
}

[[nodiscard]] auto revoke_refresh_tokens_for_user(PersistentStore& store, std::string_view user_id) -> std::size_t
{
    if (!record_and_persist(store, record_statement("revoke_user_refresh_tokens",
                                                    "UPDATE refresh_tokens SET revoked = $1 WHERE user_id = $2",
                                                    {
                                                        {"true",               false},
                                                        {std::string{user_id}, false}
    })))
    {
        return 0U;
    }
    return store.refresh_tokens.revoke_for_user(user_id);
}

[[nodiscard]] auto revoke_refresh_tokens_for_device(PersistentStore& store, std::string_view user_id,
                                                    std::string_view device_id) -> std::size_t
{
    if (!record_and_persist(
            store,
            record_statement("revoke_device_refresh_tokens",
                             "UPDATE refresh_tokens SET revoked = $1 WHERE user_id = $2 AND "
                             "device_id = $3",
                             {
                                 {"true",                 false},
                                 {std::string{user_id},   false},
                                 {std::string{device_id}, false}
    })))
    {
        return 0U;
    }
    return store.refresh_tokens.revoke_for_device(user_id, device_id);
}

[[nodiscard]] auto revoke_refresh_tokens_with_predecessor(PersistentStore& store, std::string_view predecessor_hash)
    -> std::size_t
{
    if (predecessor_hash.empty())
    {
        return 0U;
    }
    if (!record_and_persist(store,
                            record_statement("revoke_refresh_tokens_with_predecessor",
                                             "UPDATE refresh_tokens SET revoked = $1 WHERE predecessor_hash = $2",
                                             {
                                                 {"true",                        false},
                                                 {std::string{predecessor_hash}, true }
    })))
    {
        return 0U;
    }
    return store.refresh_tokens.revoke_with_predecessor(predecessor_hash);
}

// M-05: revokes every access and refresh token belonging to `user_id` EXCEPT
// those of `keep_device_id`.
//
// This replaces an earlier revoke-everything-then-restore-one-device pair. That
// approach could not distinguish the tokens it had just revoked from tokens
// revoked days earlier by a logout, an admin action, or a previous password
// change, so restoring the caller's device un-revoked all of them. A password
// change is precisely the action a user takes after a compromise, and it
// resurrected the attacker's token for that device.
//
// There is deliberately no inverse "restore" helper: no code path should be
// able to un-revoke a credential. Revocation is one-way, so that a token which
// has ever been revoked can never authenticate again.
[[nodiscard]] auto revoke_tokens_for_user_except_device(PersistentStore& store, std::string_view user_id,
                                                        std::string_view keep_device_id) -> std::size_t
{
    auto revoked = std::size_t{0U};
    if (record_and_persist(
            store, record_statement(
                       "revoke_user_access_tokens_except_device",
                       "UPDATE access_tokens SET revoked = $1 WHERE user_id = $2 AND "
                       "device_id <> $3",
                       {
                           {"true",                      false},
                           {std::string{user_id},        false},
                           {std::string{keep_device_id}, false}
    })))
    {
        revoked += store.access_tokens.revoke_for_user_except_device(user_id, keep_device_id);
    }
    if (record_and_persist(
            store, record_statement(
                       "revoke_user_refresh_tokens_except_device",
                       "UPDATE refresh_tokens SET revoked = $1 WHERE user_id = $2 AND "
                       "device_id <> $3",
                       {
                           {"true",                      false},
                           {std::string{user_id},        false},
                           {std::string{keep_device_id}, false}
    })))
    {
        revoked += store.refresh_tokens.revoke_for_user_except_device(user_id, keep_device_id);
    }
    return revoked;
}

// ADR-0808: an `oauth_sessions` row never outlives every credential of its device, so ending all of a device's or a
// user's tokens deletes the matching rows in the same transaction, and memory follows only the commit.
[[nodiscard]] auto revoke_user_credentials(PersistentStore& store, std::string_view user_id,
                                           std::optional<std::string_view> keep_device_id) -> bool
{
    auto statements = std::vector<PreparedStatement>{};
    if (keep_device_id.has_value())
    {
        statements.push_back(record_statement(
            "revoke_user_access_tokens_except_device",
            "UPDATE access_tokens SET revoked = $1 WHERE user_id = $2 AND "
            "device_id <> $3",
            {
                {"true",                       false},
                {std::string{user_id},         false},
                {std::string{*keep_device_id}, false}
        }));
        statements.push_back(record_statement(
            "revoke_user_refresh_tokens_except_device",
            "UPDATE refresh_tokens SET revoked = $1 WHERE user_id = $2 AND "
            "device_id <> $3",
            {
                {"true",                       false},
                {std::string{user_id},         false},
                {std::string{*keep_device_id}, false}
        }));
    }
    else
    {
        statements.push_back(record_statement("revoke_user_access_tokens",
                                              "UPDATE access_tokens SET revoked = $1 WHERE user_id = $2",
                                              {
                                                  {"true",               false},
                                                  {std::string{user_id}, false}
        }));
        statements.push_back(record_statement("revoke_user_refresh_tokens",
                                              "UPDATE refresh_tokens SET revoked = $1 WHERE user_id = $2",
                                              {
                                                  {"true",               false},
                                                  {std::string{user_id}, false}
        }));
    }
    statements.push_back(delete_oauth_sessions_of_user_statement(user_id, keep_device_id));
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    if (keep_device_id.has_value())
    {
        std::ignore = store.access_tokens.revoke_for_user_except_device(user_id, *keep_device_id);
        std::ignore = store.refresh_tokens.revoke_for_user_except_device(user_id, *keep_device_id);
    }
    else
    {
        std::ignore = store.access_tokens.revoke_for_user(user_id);
        std::ignore = store.refresh_tokens.revoke_for_user(user_id);
    }
    forget_oauth_sessions_of_user(store, user_id, keep_device_id);
    return true;
}

[[nodiscard]] auto revoke_device_tokens(PersistentStore& store, std::string_view user_id, std::string_view device_id)
    -> bool
{
    auto statements = std::vector<PreparedStatement>{};
    statements.push_back(
        record_statement("revoke_device_access_tokens",
                         "UPDATE access_tokens SET revoked = $1 WHERE user_id = $2 AND "
                         "device_id = $3",
                         {
                             {"true",                 false},
                             {std::string{user_id},   false},
                             {std::string{device_id}, false}
    }));
    statements.push_back(
        record_statement("revoke_device_refresh_tokens",
                         "UPDATE refresh_tokens SET revoked = $1 WHERE user_id = $2 AND "
                         "device_id = $3",
                         {
                             {"true",                 false},
                             {std::string{user_id},   false},
                             {std::string{device_id}, false}
    }));
    statements.push_back(delete_oauth_session_of_device_statement(user_id, device_id));
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    std::ignore = store.access_tokens.revoke_for_device(user_id, device_id);
    std::ignore = store.refresh_tokens.revoke_for_device(user_id, device_id);
    std::ignore = store.oauth.erase_session(user_id, device_id);
    return true;
}

[[nodiscard]] auto update_device_display_name(PersistentStore& store, std::string_view user_id,
                                              std::string_view device_id, std::string_view display_name) -> bool
{
    auto const existing = std::ranges::find_if(store.devices, [user_id, device_id](PersistentDevice const& device) {
        return device.user_id == user_id && device.device_id == device_id;
    });
    if (existing == store.devices.end())
    {
        return false;
    }
    if (!record_and_persist(
            store, record_statement("update_device_display_name",
                                    "UPDATE devices SET display_name = $1 WHERE user_id = $2 AND "
                                    "device_id = $3",
                                    {public_value(display_name), public_value(user_id), public_value(device_id)})))
    {
        return false;
    }
    existing->display_name = std::string{display_name};
    return true;
}

[[nodiscard]] auto delete_device(PersistentStore& store, std::string_view user_id, std::string_view device_id) -> bool
{
    // Found through the user's own rows (run-3 C02), so an absent device costs the user's rows, not the table.
    if (!has_user_device(store, user_id, device_id))
    {
        return false;
    }
    // A deleted device's identity, one-time and fallback keys go with it, in the same transaction:
    // /keys/query returns "the current devices and identity keys", and a key left behind has
    // clients encrypting to a device that no longer exists (to-device messages for it are dropped).
    // The to-device messages addressed to this device go too, or a later login that reuses the device ID
    // receives room keys sent to the old one (ADR-0471). Broadcast rows (empty or `*` target device) belong to
    // all of the user's devices and stay.
    auto const parameters = std::vector<BoundValue>{public_value(user_id), public_value(device_id)};
    auto const statements = std::vector<PreparedStatement>{
        record_statement("delete_device", "DELETE FROM devices WHERE user_id = $1 AND device_id = $2", parameters),
        record_statement("delete_device_keys_of_device",
                         "DELETE FROM device_keys WHERE user_id = $1 AND device_id = $2", parameters),
        record_statement("delete_one_time_keys_of_device",
                         "DELETE FROM one_time_keys WHERE user_id = $1 AND device_id = $2", parameters),
        record_statement("delete_fallback_keys_of_device",
                         "DELETE FROM fallback_keys WHERE user_id = $1 AND device_id = $2", parameters),
        record_statement("delete_to_device_messages_of_device",
                         "DELETE FROM to_device_messages WHERE target_user_id = $1 AND target_device_id = $2",
                         parameters),
        // An OAuth device's session row goes with the device (ADR-0776), so the two never disagree.
        delete_oauth_session_of_device_statement(user_id, device_id),
    };
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    std::ignore = store.oauth.erase_session(user_id, device_id);
    // The erase keeps the vector's order, so it shifts the rows after it once, for a device that exists.
    store.devices.erase(std::ranges::find_if(store.devices, [user_id, device_id](PersistentDevice const& device) {
        return device.user_id == user_id && device.device_id == device_id;
    }));
    store.device_user_index.rebuild(store.devices, device_group_of);
    auto const of_device = [user_id, device_id](auto const& key) {
        return key.user_id == user_id && key.device_id == device_id;
    };
    // Each key table drops the device's rows through its index (ADR-0603): the work is the device's own rows.
    sync_device_key_index(store);
    sync_one_time_key_index(store);
    sync_fallback_key_index(store);
    erase_from_group(store.device_keys, store.device_key_user_index, std::string{user_id}, device_key_group_of,
                     of_device, store.device_table_rows_examined);
    erase_from_group(store.one_time_keys, store.one_time_key_device_index, composite_key({user_id, device_id}),
                     one_time_key_group_of, of_device, store.key_rows_examined);
    erase_from_group(store.fallback_keys, store.fallback_key_device_index, composite_key({user_id, device_id}),
                     fallback_key_group_of, of_device, store.key_rows_examined);
    sync_to_device_indexes(store);
    erase_to_device_positions(store, positions_in_group(store.to_device_recipient_index, store.to_device_messages,
                                                        composite_key({user_id, device_id}),
                                                        to_device_recipient_group_of, store.to_device_rows_examined));
    return true;
}

[[nodiscard]] auto store_server_signing_key(PersistentStore& store, PersistentServerSigningKey key) -> bool
{
    if (key.server_name.empty() || key.key_id.empty() || key.public_key.empty() || key.valid_until_ts == 0U)
    {
        return false;
    }
    // A retired row is valid until it expired and no longer, and never holds a secret: this server's own keys
    // are retired by moving valid_until_ts, not by an expiry (ADR-0425).
    if (key.expired_ts != 0U)
    {
        if (!key.secret_key.empty())
        {
            return false;
        }
        key.valid_until_ts = key.expired_ts;
    }
    // FED-1 (ADR-0083): a row that holds a secret is a key this server
    // generated, and its public key is what our own signatures are verified
    // against. A write without a secret (a key fetched over federation, or a
    // retirement) may change its validity but never its public key, and no
    // write may give it an expiry. Checked here, before the upsert, so
    // neither the database row nor the in-memory mirror is touched; done in
    // C++ so it does not depend on how the backend stores secret_key.
    if (key.secret_key.empty())
    {
        auto const lock = store.server_signing_keys_mutex.acquire();
        auto const position = find_server_signing_key_position(store, key.server_name, key.key_id);
        auto const* const existing = position.has_value() ? &store.server_signing_keys[*position] : nullptr;
        if (existing != nullptr && !existing->secret_key.empty() &&
            (existing->public_key != key.public_key || key.expired_ts != 0U))
        {
            log_diagnostic("server_signing_key.rejected",
                           {
                               {"server_name", key.server_name,                                         false},
                               {"key_id",      key.key_id,                                              false},
                               {"reason",      "secretless write would replace a generated public key", false}
            },
                           observability::LogEventSeverity::warning);
            return false;
        }
    }
    // Retirement is one way and the earliest expiry wins. The SQL applies the same rule against the stored
    // row, so two writers cannot raise an expiry between them; the in-memory merge below mirrors it.
    auto const expired_text = key.expired_ts == 0U ? std::string{} : std::to_string(key.expired_ts);
    auto const earliest_expiry =
        "CASE WHEN CAST($6 AS TEXT) = '' THEN server_signing_keys.expired_ts "
        "WHEN server_signing_keys.expired_ts = '' THEN CAST($6 AS TEXT) "
        "WHEN CAST(CAST($6 AS TEXT) AS BIGINT) < CAST(server_signing_keys.expired_ts AS BIGINT) THEN CAST($6 AS TEXT) "
        "ELSE server_signing_keys.expired_ts END";
    auto const upsert =
        std::string{"INSERT INTO server_signing_keys VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (server_name, key_id) "
                    "DO UPDATE SET public_key = CASE WHEN server_signing_keys.expired_ts = '' THEN $3 "
                    "ELSE server_signing_keys.public_key END, valid_until_ts = CASE WHEN CAST($6 AS TEXT) = '' AND "
                    "server_signing_keys.expired_ts = '' THEN $4 WHEN CAST($6 AS TEXT) = '' THEN "
                    "server_signing_keys.expired_ts WHEN server_signing_keys.expired_ts = '' THEN CAST($6 AS TEXT) "
                    "WHEN CAST(CAST($6 AS TEXT) AS BIGINT) < CAST(server_signing_keys.expired_ts AS BIGINT) THEN "
                    "CAST($6 AS TEXT) ELSE server_signing_keys.expired_ts END, expired_ts = "} +
        earliest_expiry + ", secret_key = CASE WHEN $5 = '' THEN server_signing_keys.secret_key ELSE $5 END";
    if (!record_and_persist(store, record_statement("upsert_server_signing_key", upsert,
                                                    {
                                                        public_value(key.server_name),
                                                        public_value(key.key_id),
                                                        public_value(key.public_key),
                                                        public_value(std::to_string(key.valid_until_ts)),
                                                        // `secret_key` is a BLOB column: bind it as binary so it is
                                                        // byte-exact on PostgreSQL (still sensitive: never traced).
                                                        {key.secret_key, true, true},
                                                        public_value(expired_text),
    })))
    {
        return false;
    }
    auto const lock = store.server_signing_keys_mutex.acquire();
    // The row is changed in place; the index holds positions, which an in-place change does not move.
    auto const position = find_server_signing_key_position(store, key.server_name, key.key_id);
    auto* const existing = position.has_value() ? &store.server_signing_keys[*position] : nullptr;
    if (existing != nullptr)
    {
        if (existing->expired_ts == 0U)
        {
            existing->public_key = std::move(key.public_key);
        }
        if (key.expired_ts != 0U)
        {
            existing->expired_ts =
                existing->expired_ts == 0U ? key.expired_ts : std::min(existing->expired_ts, key.expired_ts);
        }
        existing->valid_until_ts = existing->expired_ts != 0U ? existing->expired_ts : key.valid_until_ts;
        if (!key.secret_key.empty())
        {
            existing->secret_key = std::move(key.secret_key);
        }
        return true;
    }
    append_server_signing_key(store, std::move(key));
    return true;
}

[[nodiscard]] auto find_server_signing_key(PersistentStore const& store, std::string_view server_name,
                                           std::string_view key_id) -> std::optional<PersistentServerSigningKey>
{
    auto const lock = store.server_signing_keys_mutex.acquire();
    auto const position = find_server_signing_key_position(store, server_name, key_id);
    return position.has_value() ? std::optional<PersistentServerSigningKey>{store.server_signing_keys[*position]}
                                : std::nullopt;
}

[[nodiscard]] auto snapshot_server_signing_keys(PersistentStore const& store) -> std::vector<PersistentServerSigningKey>
{
    auto const lock = store.server_signing_keys_mutex.acquire();
    return store.server_signing_keys;
}

[[nodiscard]] auto snapshot_server_signing_keys_of(PersistentStore const& store, std::string_view server_name)
    -> std::vector<PersistentServerSigningKey>
{
    auto const lock = store.server_signing_keys_mutex.acquire();
    auto rows = std::vector<PersistentServerSigningKey>{};
    if (store.server_signing_key_index.in_step(store.server_signing_keys.size()))
    {
        store.server_signing_key_index.for_each(std::string{server_name}, [&](std::size_t position) {
            rows.push_back(store.server_signing_keys[position]);
            return true;
        });
        return rows;
    }
    for (auto const& row : store.server_signing_keys)
    {
        if (row.server_name == server_name)
        {
            rows.push_back(row);
        }
    }
    return rows;
}

[[nodiscard]] auto refresh_remote_signing_keys(PersistentStore& store, std::string_view server_name) -> bool
{
    auto rows = std::optional<std::vector<PersistentServerSigningKey>>{};
    if (store.remote_signing_key_source)
    {
        // The federation worker's store (ADR-0733): main answers from its own key table, public columns only.
        rows = store.remote_signing_key_source(server_name);
    }
    else if (store.backend == PersistentStoreBackend::memory)
    {
        return true;
    }
    else
    {
        rows = detail::load_remote_signing_keys_from_backend(store, server_name);
    }
    if (!rows.has_value())
    {
        log_diagnostic("server_signing_keys.refresh_failed",
                       {
                           {"server_name", std::string{server_name}, false}
        },
                       observability::LogEventSeverity::warning);
        return false;
    }
    auto const lock = store.server_signing_keys_mutex.acquire();
    for (auto& row : *rows)
    {
        // Only the asked server's public rows are taken, whatever the source answered.
        if (row.server_name != server_name || !row.secret_key.empty())
        {
            continue;
        }
        // Only the public columns were read. A row this process holds with a
        // secret is this server's own key: leave it exactly as it is.
        auto const position = find_server_signing_key_position(store, row.server_name, row.key_id);
        auto* const existing = position.has_value() ? &store.server_signing_keys[*position] : nullptr;
        if (existing == nullptr)
        {
            append_server_signing_key(store, std::move(row));
        }
        else if (existing->secret_key.empty())
        {
            // The database is authoritative, but retirement is one way here too: a retired row stays retired
            // and keeps its key and the earlier expiry.
            if (existing->expired_ts == 0U)
            {
                existing->public_key = std::move(row.public_key);
            }
            if (row.expired_ts != 0U)
            {
                existing->expired_ts =
                    existing->expired_ts == 0U ? row.expired_ts : std::min(existing->expired_ts, row.expired_ts);
            }
            existing->valid_until_ts = existing->expired_ts != 0U ? existing->expired_ts : row.valid_until_ts;
        }
    }
    return true;
}

[[nodiscard]] auto store_federation_destination(PersistentStore& store, PersistentFederationDestination destination)
    -> bool
{
    if (destination.server_name.empty() || destination.state.empty())
    {
        return false;
    }
    if (!record_and_persist(
            store,
            record_statement("upsert_federation_destination",
                             "INSERT INTO federation_destinations VALUES ($1, $2, $3, $4, $5) ON CONFLICT "
                             "(server_name) DO UPDATE SET state = $2, retry_after_ts = $3, last_success_ts = $4, "
                             "consecutive_failures = $5",
                             {public_value(destination.server_name), public_value(destination.state),
                              public_value(std::to_string(destination.retry_after_ts)),
                              public_value(std::to_string(destination.last_success_ts)),
                              public_value(std::to_string(destination.consecutive_failures))})))
    {
        return false;
    }
    auto const existing = std::ranges::find_if(store.federation_destinations,
                                               [&destination](PersistentFederationDestination const& current) {
                                                   return current.server_name == destination.server_name;
                                               });
    if (existing != store.federation_destinations.end())
    {
        *existing = std::move(destination);
        return true;
    }
    store.federation_destinations.push_back(std::move(destination));
    return true;
}

namespace
{

    [[nodiscard]] auto upsert_federation_transaction_statement(PersistentFederationTransaction const& transaction)
        -> PreparedStatement
    {
        return record_statement(
            "upsert_federation_transaction",
            "INSERT INTO federation_transactions (transaction_id, server_name, json, method, target, origin, "
            "origin_server_ts, body, retry_count, next_retry_ts) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, "
            "$10) ON CONFLICT (transaction_id) DO UPDATE SET server_name = $2, json = $3, method = $4, target = "
            "$5, origin = $6, origin_server_ts = $7, body = $8, retry_count = $9, next_retry_ts = $10",
            {public_value(transaction.transaction_id), public_value(transaction.server_name),
             sensitive_value(transaction.body), public_value(transaction.method), public_value(transaction.target),
             public_value(transaction.origin), public_value(transaction.origin_server_ts),
             sensitive_value(transaction.body), public_value(std::to_string(transaction.retry_count)),
             public_value(std::to_string(transaction.next_retry_ts))});
    }

    [[nodiscard]] auto federation_transaction_index_in_step(PersistentStore const& store) noexcept -> bool
    {
        return store.federation_transaction_indexed_rows == store.federation_transactions.size();
    }

    // The position of the transaction `transaction_id` names. Through the index while it is in step, else by scan.
    [[nodiscard]] auto find_federation_transaction_position(PersistentStore const& store,
                                                            std::string_view transaction_id)
        -> std::optional<std::size_t>
    {
        if (federation_transaction_index_in_step(store))
        {
            auto const entry = store.federation_transaction_index.find(std::string{transaction_id});
            if (entry == store.federation_transaction_index.end())
            {
                return std::nullopt;
            }
            if (entry->second < store.federation_transactions.size() &&
                store.federation_transactions[entry->second].transaction_id == transaction_id)
            {
                return entry->second;
            }
        }
        for (auto position = std::size_t{0U}; position < store.federation_transactions.size(); ++position)
        {
            if (store.federation_transactions[position].transaction_id == transaction_id)
            {
                return position;
            }
        }
        return std::nullopt;
    }

} // namespace

auto rebuild_federation_transaction_index(PersistentStore& store) -> void
{
    store.federation_transaction_index.clear();
    store.federation_transaction_index.reserve(store.federation_transactions.size());
    for (auto position = std::size_t{0U}; position < store.federation_transactions.size(); ++position)
    {
        store.federation_transaction_index.emplace(store.federation_transactions[position].transaction_id, position);
    }
    store.federation_transaction_indexed_rows = store.federation_transactions.size();
}

[[nodiscard]] auto store_federation_transactions(PersistentStore& store,
                                                 std::vector<PersistentFederationTransaction> transactions) -> bool
{
    if (transactions.empty())
    {
        return true;
    }
    if (!std::ranges::all_of(transactions, [](PersistentFederationTransaction const& transaction) {
            return federation_transaction_is_valid(transaction);
        }))
    {
        return false;
    }
    auto statements = std::vector<PreparedStatement>{};
    statements.reserve(transactions.size());
    for (auto const& transaction : transactions)
    {
        statements.push_back(upsert_federation_transaction_statement(transaction));
    }
    // One commit for the whole batch (ADR-0441): every row is durable together or none is, and the mirror
    // below changes only after the commit, so a failure leaves memory and the database equal.
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    if (!federation_transaction_index_in_step(store))
    {
        rebuild_federation_transaction_index(store);
    }
    for (auto& transaction : transactions)
    {
        if (auto const position = find_federation_transaction_position(store, transaction.transaction_id);
            position.has_value())
        {
            store.federation_transactions[*position] = std::move(transaction);
            continue;
        }
        store.federation_transaction_index.emplace(transaction.transaction_id, store.federation_transactions.size());
        store.federation_transactions.push_back(std::move(transaction));
        store.federation_transaction_indexed_rows = store.federation_transactions.size();
    }
    return true;
}

[[nodiscard]] auto store_federation_transaction(PersistentStore& store, PersistentFederationTransaction transaction)
    -> bool
{
    auto batch = std::vector<PersistentFederationTransaction>{};
    batch.push_back(std::move(transaction));
    return store_federation_transactions(store, std::move(batch));
}

[[nodiscard]] auto delete_federation_transaction(PersistentStore& store, std::string_view transaction_id) -> bool
{
    if (transaction_id.empty())
    {
        return false;
    }
    if (!record_and_persist(store, record_statement("delete_federation_transaction",
                                                    "DELETE FROM federation_transactions WHERE transaction_id = $1",
                                                    {public_value(transaction_id)})))
    {
        return false;
    }
    auto const position = find_federation_transaction_position(store, transaction_id);
    if (!position.has_value())
    {
        return true;
    }
    store.federation_transactions.erase(store.federation_transactions.begin() + static_cast<std::ptrdiff_t>(*position));
    rebuild_federation_transaction_index(store);
    return true;
}

[[nodiscard]] auto delete_federation_transactions(PersistentStore& store, std::span<std::string const> transaction_ids)
    -> bool
{
    if (transaction_ids.empty())
    {
        return true;
    }
    auto statements = std::vector<PreparedStatement>{};
    statements.reserve(transaction_ids.size());
    for (auto const& transaction_id : transaction_ids)
    {
        statements.push_back(record_statement("delete_federation_transaction",
                                              "DELETE FROM federation_transactions WHERE transaction_id = $1",
                                              {public_value(transaction_id)}));
    }
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    auto const doomed = std::unordered_set<std::string_view>{transaction_ids.begin(), transaction_ids.end()};
    std::erase_if(store.federation_transactions, [&doomed](PersistentFederationTransaction const& transaction) {
        return doomed.contains(transaction.transaction_id);
    });
    rebuild_federation_transaction_index(store);
    return true;
}

auto reconstruct_event_relations(PersistentStore& store) -> void
{
    // Gathered by row position first, then written with one modify() per row.
    auto const count = store.events.size();
    auto prev_event_ids = std::vector<std::vector<std::string>>(count);
    auto auth_event_ids = std::vector<std::vector<std::string>>(count);
    auto signatures = std::vector<std::vector<events::EventSignature>>(count);
    auto const position_of = [&store](std::string_view event_id) -> std::optional<std::size_t> {
        auto const event = store.events.find(event_id);
        if (event == store.events.end())
        {
            return std::nullopt;
        }
        return static_cast<std::size_t>(event - store.events.begin());
    };
    for (auto const& edge : store.event_edges)
    {
        if (auto const position = position_of(edge.event_id))
        {
            prev_event_ids[*position].push_back(edge.prev_event_id);
        }
    }
    for (auto const& auth : store.event_auth)
    {
        if (auto const position = position_of(auth.event_id))
        {
            auth_event_ids[*position].push_back(auth.auth_event_id);
        }
    }
    for (auto const& signature : store.event_signatures)
    {
        if (auto const position = position_of(signature.event_id))
        {
            signatures[*position].push_back({signature.server_name, signature.key_id, signature.signature});
        }
    }
    for (auto position = std::size_t{0U}; position < count; ++position)
    {
        store.events.modify(store.events.begin() + static_cast<std::ptrdiff_t>(position), [&](PersistentEvent& event) {
            event.prev_event_ids = std::move(prev_event_ids[position]);
            event.auth_event_ids = std::move(auth_event_ids[position]);
            event.signatures = std::move(signatures[position]);
        });
    }
}

[[nodiscard]] auto load_room_snapshot(PersistentStore const& store, std::string_view room_id)
    -> std::optional<RoomReloadSnapshot>
{
    if (store.backend == PersistentStoreBackend::memory)
    {
        auto unchanged = RoomReloadSnapshot{};
        unchanged.nothing_to_apply = true;
        return unchanged;
    }
    auto snapshot = detail::load_room_snapshot_from_backend(store, room_id);
    if (!snapshot.has_value())
    {
        log_diagnostic("room.reload_failed",
                       {
                           {"room_id", std::string{room_id}, false}
        },
                       observability::LogEventSeverity::warning);
    }
    else
    {
        snapshot->room_id = std::string{room_id};
    }
    return snapshot;
}

[[nodiscard]] auto reload_room(PersistentStore& store, std::string_view room_id) -> bool
{
    auto snapshot = load_room_snapshot(store, room_id);
    if (!snapshot.has_value())
    {
        return false;
    }
    apply_room_snapshot(store, std::move(*snapshot));
    return true;
}

auto apply_room_snapshot(PersistentStore& store, RoomReloadSnapshot snapshot) -> void
{
    if (snapshot.nothing_to_apply)
    {
        return;
    }
    auto const& room_id = snapshot.room_id;
    store.resolved_state_memo.forget_room(room_id);
    store.state_before_memo.forget_room(room_id);
    store.state_change_log.forget_room(room_id);
    ++store.room_state_revisions[room_id];

    // Replace this room's slice of the store: drop every existing row keyed
    // to room_id (rooms/memberships/invites/state and this room's own
    // events), plus the relation-table rows keyed to those event ids, then
    // insert the freshly-read snapshot. Erasing by event id (not just
    // room_id) before reinserting is what keeps event_edges/event_auth/
    // event_signatures from accumulating duplicates across repeated reloads.
    auto stale_event_ids = std::unordered_set<std::string>{};
    for (auto const& event : store.events.room_in_stream_order(room_id))
    {
        stale_event_ids.insert(event.event_id);
    }
    for (auto const& event : snapshot.events)
    {
        stale_event_ids.insert(event.event_id);
    }

    std::erase_if(store.rooms, [&](PersistentRoom const& r) {
        return r.room_id == room_id;
    });
    std::erase_if(store.memberships, [&](PersistentMembership const& m) {
        return m.room_id == room_id;
    });
    std::erase_if(store.invites, [&](PersistentInvite const& i) {
        return i.room_id == room_id;
    });
    std::erase_if(store.state, [&](PersistentStateEvent const& s) {
        return s.room_id == room_id;
    });
    std::ignore = store.events.erase_if([&](PersistentEvent const& e) {
        return e.room_id == room_id;
    });
    std::erase_if(store.event_edges, [&](PersistentEventEdge const& e) {
        return stale_event_ids.contains(e.event_id);
    });
    std::erase_if(store.event_auth, [&](PersistentEventAuth const& e) {
        return stale_event_ids.contains(e.event_id);
    });
    std::erase_if(store.event_signatures, [&](PersistentEventSignature const& e) {
        return stale_event_ids.contains(e.event_id);
    });

    // The room's state groups (ADR-0064): the groups keyed to room_id, the entries of those groups,
    // and the room's events' group mappings. Federation reads judge an event on its recorded group
    // and fail closed without one, so a worker that reloaded the events but not the groups would
    // treat every event created after it started as invisible. Only this room's rows are touched.
    auto stale_group_ids = std::unordered_set<std::string>{};
    for (auto const& group : store.state_groups)
    {
        if (group.room_id == room_id)
        {
            stale_group_ids.insert(group.state_group_id);
        }
    }
    for (auto const& group : snapshot.state_groups)
    {
        stale_group_ids.insert(group.state_group_id);
    }
    std::ignore = store.state_groups.erase_if([&](PersistentStateGroup const& g) {
        return stale_group_ids.contains(g.state_group_id);
    });
    std::ignore = store.state_group_state.erase_if([&](PersistentStateGroupStateEntry const& e) {
        return stale_group_ids.contains(e.state_group_id);
    });
    std::ignore = store.event_state_groups.erase_if([&](PersistentEventStateGroup const& m) {
        return stale_event_ids.contains(m.event_id);
    });
    std::ignore = store.state_groups.insert_all(std::move(snapshot.state_groups));
    store.state_group_state.insert_all(std::move(snapshot.state_group_state));
    store.event_state_groups.insert_all(std::move(snapshot.event_state_groups));

    if (snapshot.room.has_value())
    {
        store.rooms.push_back(std::move(*snapshot.room));
    }
    for (auto& membership : snapshot.memberships)
    {
        store.memberships.push_back(std::move(membership));
    }
    for (auto& invite : snapshot.invites)
    {
        store.invites.push_back(std::move(invite));
    }
    for (auto& state : snapshot.state)
    {
        store.state.push_back(std::move(state));
    }
    // The erase above shifted every later row; a pushed row alone would not repair the indexes.
    rebuild_state_index(store);
    rebuild_membership_index(store);
    rebuild_invite_indexes(store);
    for (auto& event : snapshot.events)
    {
        for (auto const& prev_id : event.prev_event_ids)
        {
            store.event_edges.push_back({event.event_id, prev_id});
        }
        for (auto const& auth_id : event.auth_event_ids)
        {
            store.event_auth.push_back({event.event_id, auth_id});
        }
        for (auto const& signature : event.signatures)
        {
            store.event_signatures.push_back(
                {event.event_id, signature.server_name, signature.key_id, signature.signature});
        }
    }
    std::ignore = store.events.insert_all(std::move(snapshot.events));
    // The room's tips are the snapshot's (ADR-0733), each charged to the server of its event's sender.
    store.forward_extremities.erase_room(room_id);
    for (auto& tip : snapshot.forward_extremities)
    {
        auto const event = store.events.find(tip.event_id);
        auto const sender = event != store.events.end() ? event->sender_user_id : std::string{};
        std::ignore = store.forward_extremities.insert(std::move(tip), sender);
    }
    // The room's sticky rows are the snapshot's (ADR-0858). A row of another room, or one a store refuses, is not
    // taken: the snapshot read the room's rows only.
    std::ignore = store.sticky_events.erase_room(room_id);
    for (auto& row : snapshot.sticky_events)
    {
        if (row.room_id == room_id)
        {
            std::ignore = store.sticky_events.insert(std::move(row));
        }
    }
}

auto fill_store_from_room_snapshots(PersistentStore& store, std::vector<RoomReloadSnapshot> snapshots) -> std::size_t
{
    // Each table is inserted once: EventTable::insert_all merges the stream order of everything it holds, so a call
    // per room would cost rooms times rows.
    auto events = std::vector<PersistentEvent>{};
    auto groups = std::vector<PersistentStateGroup>{};
    auto group_entries = std::vector<PersistentStateGroupStateEntry>{};
    auto mappings = std::vector<PersistentEventStateGroup>{};
    auto tips = std::vector<PersistentForwardExtremity>{};
    auto rooms_added = std::size_t{0U};
    for (auto& snapshot : snapshots)
    {
        if (snapshot.nothing_to_apply)
        {
            continue;
        }
        if (snapshot.room.has_value())
        {
            store.rooms.push_back(std::move(*snapshot.room));
            ++rooms_added;
        }
        std::ranges::move(snapshot.memberships, std::back_inserter(store.memberships));
        std::ranges::move(snapshot.invites, std::back_inserter(store.invites));
        std::ranges::move(snapshot.state, std::back_inserter(store.state));
        for (auto& event : snapshot.events)
        {
            for (auto const& prev_id : event.prev_event_ids)
            {
                store.event_edges.push_back({event.event_id, prev_id});
            }
            for (auto const& auth_id : event.auth_event_ids)
            {
                store.event_auth.push_back({event.event_id, auth_id});
            }
            for (auto const& signature : event.signatures)
            {
                store.event_signatures.push_back(
                    {event.event_id, signature.server_name, signature.key_id, signature.signature});
            }
            events.push_back(std::move(event));
        }
        std::ranges::move(snapshot.state_groups, std::back_inserter(groups));
        std::ranges::move(snapshot.state_group_state, std::back_inserter(group_entries));
        std::ranges::move(snapshot.event_state_groups, std::back_inserter(mappings));
        std::ranges::move(snapshot.forward_extremities, std::back_inserter(tips));
        for (auto& row : snapshot.sticky_events)
        {
            if (row.room_id == snapshot.room_id)
            {
                std::ignore = store.sticky_events.insert(std::move(row));
            }
        }
    }
    std::ignore = store.events.insert_all(std::move(events));
    std::ignore = store.state_groups.insert_all(std::move(groups));
    store.state_group_state.insert_all(std::move(group_entries));
    store.event_state_groups.insert_all(std::move(mappings));
    for (auto& tip : tips)
    {
        auto const event = store.events.find(tip.event_id);
        auto const sender = event != store.events.end() ? event->sender_user_id : std::string{};
        std::ignore = store.forward_extremities.insert(std::move(tip), sender);
    }
    rebuild_state_index(store);
    rebuild_membership_index(store);
    rebuild_key_indexes(store);
    rebuild_redaction_state(store);
    return rooms_added;
}

[[nodiscard]] auto load_room_ids(PersistentStore const& store) -> std::optional<std::vector<std::string>>
{
    return detail::load_room_ids_from_backend(store);
}

[[nodiscard]] auto public_signing_keys_of_server(PersistentStore const& store, std::string_view server_name,
                                                 std::size_t max_rows) -> std::vector<PersistentServerSigningKey>
{
    auto keys = std::vector<PersistentServerSigningKey>{};
    // Returns false once the cap is reached, which ends either walk.
    auto const take = [&](PersistentServerSigningKey const& held) {
        store.server_signing_key_rows_examined.add(1U);
        if (keys.size() >= max_rows)
        {
            return false;
        }
        // A row with a secret is one of this server's own keys: never copied, not even its public half.
        if (held.server_name != server_name || !held.secret_key.empty())
        {
            return true;
        }
        auto key = PersistentServerSigningKey{held.server_name, held.key_id, held.public_key, held.valid_until_ts, {}};
        key.expired_ts = held.expired_ts;
        keys.push_back(std::move(key));
        return keys.size() < max_rows;
    };
    auto const lock = store.server_signing_keys_mutex.acquire();
    if (max_rows == 0U)
    {
        return keys;
    }
    // A federation worker may ask at any time, and main's signing path takes the same mutex: read the asked server's
    // rows through the index (C27, ADR-0713) and scan only while it is out of step.
    if (store.server_signing_key_index.in_step(store.server_signing_keys.size()))
    {
        store.server_signing_key_index.for_each(std::string{server_name}, [&](std::size_t position) {
            return take(store.server_signing_keys[position]);
        });
        return keys;
    }
    for (auto const& held : store.server_signing_keys)
    {
        if (!take(held))
        {
            break;
        }
    }
    return keys;
}

namespace
{

    // ADR-0315: the largest value a BIGINT row holds.
    constexpr auto max_sync_stream_id = static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());

    // The only way to take a sync position (ADR-0901). A position a client may hold in a token is never given out
    // again (ADR-0315), and the token follows the counter in memory, so the database must learn of every position
    // taken, also of one whose rows were refused. `commit` writes the counter in the transaction of the rows. When that
    // transaction fails, or none is made, the destructor writes the counter alone.
    class SyncPositions final
    {
    public:
        explicit SyncPositions(PersistentStore& store) noexcept
            : store_{store}
        {
        }

        SyncPositions(SyncPositions const&) = delete;
        auto operator=(SyncPositions const&) -> SyncPositions& = delete;
        SyncPositions(SyncPositions&&) = delete;
        auto operator=(SyncPositions&&) -> SyncPositions& = delete;

        // A failed write is logged and healed by the next one that succeeds, because each writes the counter's current
        // value; only a restart before that can give the positions out again (ADR-0540).
        ~SyncPositions() noexcept
        {
            if (!unrecorded_)
            {
                return;
            }
            try
            {
                if (!record_and_persist(store_, sync_stream_watermark_statement(store_.next_sync_stream_id)))
                {
                    log_diagnostic("sync_stream.watermark_persist_failed",
                                   {
                                       {"watermark", std::to_string(store_.next_sync_stream_id), false}
                    },
                                   observability::LogEventSeverity::error);
                }
            }
            // NOLINTNEXTLINE(bugprone-empty-catch): a destructor may not throw, and there is nothing left to do.
            catch (std::exception const&)
            {
                // Out of memory: a write that failed, with no memory for its log line. The next write heals it too.
            }
        }

        [[nodiscard]] auto take() -> std::uint64_t
        {
            if (store_.next_sync_stream_id >= max_sync_stream_id)
            {
                throw std::overflow_error{"the sync stream counter is at its ceiling"};
            }
            unrecorded_ = true;
            return ++store_.next_sync_stream_id;
        }

        // Commits `statements` as one transaction, with the counter when a position was taken.
        [[nodiscard]] auto commit(std::vector<PreparedStatement> statements) -> bool
        {
            if (unrecorded_)
            {
                statements.insert(statements.begin(), sync_stream_watermark_statement(store_.next_sync_stream_id));
            }
            auto const committed = commit_persistent_transaction(store_, statements);
            unrecorded_ = unrecorded_ && !committed;
            return committed;
        }

    private:
        PersistentStore& store_;
        bool unrecorded_{false};
    };

} // namespace

// Requests take sync positions after they store an event or a membership, some of them inside helpers
// that throw at the ceiling. Refusing the write while positions remain means those requests never reach
// the throw with the write already committed.
[[nodiscard]] auto sync_stream_has_write_reserve(PersistentStore const& store) -> bool
{
    if (store.next_sync_stream_id < max_sync_stream_id - sync_stream_write_reserve)
    {
        return true;
    }
    log_diagnostic("sync_stream.write_refused", {
                                                    {"reason", "counter is near its ceiling", false}
    });
    return false;
}

[[nodiscard]] auto store_room(PersistentStore& store, PersistentRoom room) -> bool
{
    if (!sync_stream_has_write_reserve(store) || room_exists(store, room.room_id))
    {
        return false;
    }
    if (!record_and_persist(
            store,
            record_statement("insert_room",
                             "INSERT INTO rooms (room_id, creator_user_id, directory_public) VALUES ($1, $2, $3)",
                             {
                                 {room.room_id,                             false},
                                 {room.creator_user_id,                     false},
                                 {room.directory_public ? "true" : "false", false}
    })))
    {
        return false;
    }
    store.rooms.push_back(std::move(room));
    return true;
}

[[nodiscard]] auto set_room_directory_public(PersistentStore& store, std::string_view room_id, bool directory_public)
    -> bool
{
    auto const room = std::ranges::find_if(store.rooms, [room_id](PersistentRoom const& candidate) {
        return candidate.room_id == room_id;
    });
    if (room == store.rooms.end())
    {
        return false;
    }
    if (!record_and_persist(
            store,
            record_statement("set_room_directory_public", "UPDATE rooms SET directory_public = $2 WHERE room_id = $1",
                             {public_value(std::string{room_id}), public_value(directory_public ? "true" : "false")})))
    {
        return false;
    }
    room->directory_public = directory_public;
    return true;
}

namespace
{

    // DB-4: a join, leave or ban ends any pending invite; an invite records one, and
    // so does a knock on a room on another server (its knock_room_state, ADR-0243).
    [[nodiscard]] auto membership_ends_invite(std::string_view membership) noexcept -> bool
    {
        return membership == "join" || membership == "leave" || membership == "ban";
    }

    [[nodiscard]] auto membership_records_invite(std::string_view membership) noexcept -> bool
    {
        return membership == "invite" || membership == "knock";
    }

    [[nodiscard]] auto membership_projection_is_valid(MembershipProjection const& projection) noexcept -> bool
    {
        return !projection.user_id.empty() && !projection.membership.empty() &&
               (!projection.invite.has_value() || membership_records_invite(projection.membership));
    }

    // Would the invite record `projection` writes pass the store's limits (ADR-0619) once the invites in `making_room`
    // have ended? A projection may leave the record's room and user for the writer to fill in, so they are filled in
    // here as the writer will.
    [[nodiscard]] auto projection_is_over_store_caps(PersistentStore& store, std::string_view room_id,
                                                     MembershipProjection const& projection,
                                                     EndedInvites const& making_room) -> bool
    {
        if (!membership_records_invite(projection.membership) || !projection.invite.has_value())
        {
            return false;
        }
        auto candidate = *projection.invite;
        candidate.room_id = std::string{room_id};
        candidate.user_id = projection.user_id;
        if (making_room.left.empty() && making_room.records_only.empty())
        {
            return invite_is_over_store_caps(store, candidate);
        }
        auto const needed = plan_remote_invite(store, candidate);
        return !needed.has_value() || !std::ranges::all_of(*needed, [&making_room](InviteKey const& key) {
            return std::ranges::find(making_room.left, key) != making_room.left.end() ||
                   std::ranges::find(making_room.records_only, key) != making_room.records_only.end();
        });
    }

    // The statements that write `projection` for `room_id`. Upserts, so the
    // statements do not depend on what the in-memory mirror held when they were
    // built: prepare_store_event_with_state may commit with the lock released.
    [[nodiscard]] auto append_membership_projection_statements(std::vector<PreparedStatement>& statements,
                                                               std::string_view room_id,
                                                               MembershipProjection const& projection) -> bool
    {
        statements.push_back(record_statement(
            "upsert_membership",
            "INSERT INTO membership (room_id, user_id, membership, stream_ordering) VALUES ($1, $2, "
            "$3, $4) ON CONFLICT (room_id, user_id) DO UPDATE SET membership = $3, stream_ordering = $4",
            {public_value(room_id), public_value(projection.user_id), public_value(projection.membership),
             public_value(std::to_string(projection.stream_ordering))}));
        if (membership_records_invite(projection.membership) && projection.invite.has_value())
        {
            auto const& invite = *projection.invite;
            auto const invite_state_json = serialize_invite_state_events_json(invite.invite_state_events_json);
            if (!invite_state_json.has_value())
            {
                return false;
            }
            statements.push_back(record_statement(
                "upsert_invite",
                "INSERT INTO invites (room_id, user_id, sender_user_id, event_id, signed_event_json, "
                "invite_state_json, stream_ordering, resident_server) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) "
                "ON CONFLICT (room_id, user_id) DO UPDATE SET sender_user_id = $3, event_id = $4, "
                "signed_event_json = $5, invite_state_json = $6, stream_ordering = $7, resident_server = $8",
                {public_value(room_id), public_value(projection.user_id), public_value(invite.sender_user_id),
                 public_value(invite.event_id), sensitive_value(invite.signed_event_json),
                 sensitive_value(*invite_state_json), public_value(std::to_string(invite.stream_ordering)),
                 public_value(invite.resident_server)}));
        }
        else if (membership_ends_invite(projection.membership))
        {
            statements.push_back(record_statement("delete_invite",
                                                  "DELETE FROM invites WHERE room_id = $1 AND user_id = $2",
                                                  {public_value(room_id), public_value(projection.user_id)}));
        }
        return true;
    }

    // Adds the row just appended to `memberships` to the per-room index, if the index was in step before it. If it
    // was not (something edited the vector behind the store's back) it stays out of step, so readers scan, until
    // the next rebuild.
    auto note_membership_row_appended(PersistentStore& store) -> void
    {
        if (!store.memberships.empty())
        {
            store.membership_key_index.note_appended(
                store.memberships.size(),
                composite_key({store.memberships.back().room_id, store.memberships.back().user_id}));
        }
        if (store.memberships.empty() || store.membership_indexed_rows + 1U != store.memberships.size())
        {
            return;
        }
        auto const position = store.memberships.size() - 1U;
        store.membership_room_index[store.memberships[position].room_id].push_back(position);
        store.membership_user_index[store.memberships[position].user_id].push_back(position);
        store.membership_indexed_rows = store.memberships.size();
    }

    // Mirrors committed projection statements into the in-memory rows.
    auto apply_membership_projection(PersistentStore& store, std::string_view room_id,
                                     MembershipProjection const& projection) -> void
    {
        sync_membership_key_index(store);
        auto const position = find_membership_position(store, room_id, projection.user_id);
        auto const row = position.has_value() ? store.memberships.begin() + static_cast<std::ptrdiff_t>(*position)
                                              : store.memberships.end();
        if (row == store.memberships.end())
        {
            store.memberships.push_back(
                {std::string{room_id}, projection.user_id, projection.membership, projection.stream_ordering});
            note_membership_row_appended(store);
        }
        else
        {
            row->membership = projection.membership;
            row->stream_ordering = projection.stream_ordering;
        }

        sync_invite_indexes(store);
        auto const invite = find_invite_position(store, room_id, projection.user_id);
        if (membership_records_invite(projection.membership) && projection.invite.has_value())
        {
            auto written = *projection.invite;
            written.room_id = std::string{room_id};
            written.user_id = projection.user_id;
            if (invite.has_value())
            {
                replace_invite_row(store, *invite, std::move(written));
            }
            else
            {
                append_invite_row(store, std::move(written));
            }
        }
        else if (membership_ends_invite(projection.membership) && invite.has_value())
        {
            erase_invite_row(store, *invite);
        }
        log_diagnostic("membership.projected",
                       {
                           {"room_id",         std::string{room_id},                       false},
                           {"user_id",         projection.user_id,                         false},
                           {"membership",      projection.membership,                      false},
                           {"stream_ordering", std::to_string(projection.stream_ordering), false}
        });
    }

    // The statements that end `ended`. False if one of them is not valid.
    [[nodiscard]] auto append_ended_invites_statements(std::vector<PreparedStatement>& statements,
                                                       EndedInvites const& ended) -> bool
    {
        for (auto const& [room_id, user_id] : ended.left)
        {
            if (!append_membership_projection_statements(statements, room_id,
                                                         {user_id, "leave", ended.stream_ordering, std::nullopt}))
            {
                return false;
            }
        }
        for (auto const& [room_id, user_id] : ended.records_only)
        {
            statements.push_back(record_statement("delete_invite",
                                                  "DELETE FROM invites WHERE room_id = $1 AND user_id = $2",
                                                  {public_value(room_id), public_value(user_id)}));
        }
        return true;
    }

    // Mirrors the committed statements of append_ended_invites_statements into the in-memory rows.
    auto apply_ended_invites(PersistentStore& store, EndedInvites const& ended) -> void
    {
        for (auto const& [room_id, user_id] : ended.left)
        {
            apply_membership_projection(store, room_id, {user_id, "leave", ended.stream_ordering, std::nullopt});
        }
        for (auto const& [room_id, user_id] : ended.records_only)
        {
            if (auto const position = find_invite_position(store, room_id, user_id); position.has_value())
            {
                erase_invite_row(store, *position);
            }
        }
    }

    // content.membership of an m.room.member event's JSON, or nullopt.
    [[nodiscard]] auto content_membership_of(std::string_view event_json) -> std::optional<std::string>
    {
        auto const parsed = canonicaljson::parse_lossless(event_json);
        if (parsed.error != canonicaljson::ParseError::none)
        {
            return std::nullopt;
        }
        auto const* event = std::get_if<canonicaljson::Object>(&parsed.value.storage());
        if (event == nullptr)
        {
            return std::nullopt;
        }
        for (auto const& member : *event)
        {
            if (member.key != "content")
            {
                continue;
            }
            auto const* content = std::get_if<canonicaljson::Object>(&member.value->storage());
            if (content == nullptr)
            {
                return std::nullopt;
            }
            for (auto const& field : *content)
            {
                if (field.key == "membership")
                {
                    auto const* value = std::get_if<std::string>(&field.value->storage());
                    return value == nullptr || value->empty() ? std::nullopt : std::optional<std::string>{*value};
                }
            }
            return std::nullopt;
        }
        return std::nullopt;
    }

} // namespace

[[nodiscard]] auto store_membership_projection(PersistentStore& store, std::string_view room_id,
                                               MembershipProjection const& projection, EndedInvites const& making_room)
    -> bool
{
    auto statements = std::vector<PreparedStatement>{};
    if (!sync_stream_has_write_reserve(store) || room_id.empty() || !membership_projection_is_valid(projection) ||
        projection_is_over_store_caps(store, room_id, projection, making_room) ||
        !append_ended_invites_statements(statements, making_room) ||
        !append_membership_projection_statements(statements, room_id, projection) ||
        !commit_persistent_transaction(store, statements))
    {
        log_diagnostic("membership.projection.rejected", {
                                                             {"room_id",    std::string{room_id},  false},
                                                             {"user_id",    projection.user_id,    false},
                                                             {"membership", projection.membership, false}
        });
        return false;
    }
    apply_ended_invites(store, making_room);
    apply_membership_projection(store, room_id, projection);
    return true;
}

[[nodiscard]] auto reconcile_memberships_with_current_state(
    PersistentStore& store, std::function<std::uint64_t()> const& allocate_stream_ordering) -> std::size_t
{
    // The current m.room.member event of every (room, user), found in one pass.
    auto member_events = std::unordered_map<std::string, PersistentEvent const*>{};
    for (auto const& state : store.state)
    {
        if (state.event_type == "m.room.member")
        {
            member_events.emplace(state.event_id, nullptr);
        }
    }
    for (auto const& event : store.events)
    {
        if (auto const found = member_events.find(event.event_id); found != member_events.end())
        {
            found->second = &event;
        }
    }

    // Every row by (room, user), so a large server reconciles in O(n log n).
    auto rows = std::map<std::pair<std::string_view, std::string_view>, PersistentMembership const*>{};
    for (auto const& membership : store.memberships)
    {
        rows.emplace(std::pair<std::string_view, std::string_view>{membership.room_id, membership.user_id},
                     &membership);
    }

    struct Correction final
    {
        std::string room_id{};
        MembershipProjection projection{};
    };
    auto corrections = std::vector<Correction>{};
    for (auto const& state : store.state)
    {
        if (state.event_type != "m.room.member")
        {
            continue;
        }
        auto const found = member_events.find(state.event_id);
        if (found == member_events.end() || found->second == nullptr || found->second->room_id != state.room_id)
        {
            continue;
        }
        auto const& event = *found->second;
        auto membership = content_membership_of(event.json);
        if (!membership.has_value())
        {
            continue;
        }
        auto const indexed = rows.find({state.room_id, state.state_key});
        auto const* row = indexed == rows.end() ? nullptr : indexed->second;
        auto const stale =
            row == nullptr || (row->membership != *membership &&
                               (row->membership == "join" || event.stream_ordering > row->stream_ordering));
        if (stale)
        {
            corrections.push_back({
                state.room_id, {state.state_key, std::move(*membership), 0U, std::nullopt}
            });
        }
    }
    if (corrections.empty())
    {
        return 0U;
    }

    auto statements = std::vector<PreparedStatement>{};
    for (auto& correction : corrections)
    {
        correction.projection.stream_ordering = allocate_stream_ordering();
        std::ignore = append_membership_projection_statements(statements, correction.room_id, correction.projection);
    }
    // In memory regardless: the rows then say what current_state, already
    // durable, says. A failed write is retried at the next startup.
    auto const persisted = commit_persistent_transaction(store, statements);
    for (auto const& correction : corrections)
    {
        apply_membership_projection(store, correction.room_id, correction.projection);
    }
    log_diagnostic("membership.reconciled",
                   {
                       {"corrected", std::to_string(corrections.size()), false},
                       {"persisted", persisted ? "true" : "false",       false}
    },
                   observability::LogEventSeverity::warning);
    return corrections.size();
}

[[nodiscard]] auto store_membership(PersistentStore& store, PersistentMembership membership) -> MembershipStoreResult
{
    if (!sync_stream_has_write_reserve(store))
    {
        return MembershipStoreResult::error;
    }
    sync_membership_key_index(store);
    if (membership_exists(store, membership))
    {
        log_diagnostic("membership.rejected", {
                                                  {"room_id",    membership.room_id,     false},
                                                  {"user_id",    membership.user_id,     false},
                                                  {"membership", membership.membership,  false},
                                                  {"reason",     "duplicate membership", false}
        });
        return MembershipStoreResult::already_exists;
    }
    if (!record_and_persist(store,
                            record_statement("insert_membership", "INSERT INTO membership VALUES ($1, $2, $3, $4)",
                                             {
                                                 {membership.room_id,                         false},
                                                 {membership.user_id,                         false},
                                                 {membership.membership,                      false},
                                                 {std::to_string(membership.stream_ordering), false}
    })))
    {
        log_diagnostic("membership.rejected", {
                                                  {"room_id",    membership.room_id,                    false},
                                                  {"user_id",    membership.user_id,                    false},
                                                  {"membership", membership.membership,                 false},
                                                  {"reason",     "persistence backend rejected insert", false}
        });
        return MembershipStoreResult::error;
    }
    log_diagnostic("membership.persisted", {
                                               {"room_id",         membership.room_id,                         false},
                                               {"user_id",         membership.user_id,                         false},
                                               {"membership",      membership.membership,                      false},
                                               {"stream_ordering", std::to_string(membership.stream_ordering), false}
    });
    store.memberships.push_back(std::move(membership));
    note_membership_row_appended(store);
    return MembershipStoreResult::stored;
}

[[nodiscard]] auto store_memberships_batch(PersistentStore& store, std::vector<PersistentMembership> rows) -> bool
{
    if (rows.empty())
    {
        return true;
    }
    if (!sync_stream_has_write_reserve(store))
    {
        return false;
    }
    sync_membership_key_index(store);
    auto statements = std::vector<PreparedStatement>{};
    statements.reserve(rows.size());
    auto seen = std::set<std::pair<std::string, std::string>>{};
    auto fresh = std::vector<PersistentMembership>{};
    auto updates = std::vector<PersistentMembership>{};
    for (auto& row : rows)
    {
        if (!seen.emplace(row.room_id, row.user_id).second)
        {
            continue;
        }
        if (membership_exists(store, row))
        {
            statements.push_back(record_statement(
                "update_membership",
                "UPDATE membership SET membership = $3, stream_ordering = $4 WHERE room_id = $1 AND user_id = $2",
                {
                    {row.room_id,                         false},
                    {row.user_id,                         false},
                    {row.membership,                      false},
                    {std::to_string(row.stream_ordering), false}
            }));
            updates.push_back(std::move(row));
        }
        else
        {
            statements.push_back(record_statement("insert_membership", "INSERT INTO membership VALUES ($1, $2, $3, $4)",
                                                  {
                                                      {row.room_id,                         false},
                                                      {row.user_id,                         false},
                                                      {row.membership,                      false},
                                                      {std::to_string(row.stream_ordering), false}
            }));
            fresh.push_back(std::move(row));
        }
    }
    if (!commit_persistent_transaction(store, statements))
    {
        log_diagnostic("membership.batch.rejected", {
                                                        {"reason", "persistence backend rejected transaction", false}
        });
        return false;
    }
    for (auto& row : updates)
    {
        // Through the membership index: the work is one lookup per row, not a walk of every room's rows.
        auto const* const held = find_membership_row(store, row.room_id, row.user_id);
        if (held != nullptr)
        {
            auto& target = store.memberships[static_cast<std::size_t>(held - store.memberships.data())];
            target.membership = std::move(row.membership);
            target.stream_ordering = row.stream_ordering;
        }
    }
    for (auto& row : fresh)
    {
        store.memberships.push_back(std::move(row));
        note_membership_row_appended(store);
    }
    return true;
}

[[nodiscard]] auto update_membership(PersistentStore& store, std::string_view room_id, std::string_view user_id,
                                     std::string_view new_membership, std::uint64_t stream_ordering) -> bool
{
    if (!sync_stream_has_write_reserve(store))
    {
        return false;
    }
    auto const it = std::ranges::find_if(store.memberships, [&](PersistentMembership const& m) {
        return m.room_id == room_id && m.user_id == user_id;
    });
    if (it == store.memberships.end())
    {
        log_diagnostic("membership.update.rejected", {
                                                         {"room_id", std::string{room_id},   false},
                                                         {"user_id", std::string{user_id},   false},
                                                         {"reason",  "membership not found", false}
        });
        return false;
    }
    // stream_ordering MUST advance on every transition, not just on first
    // insert: /sync's since-token comparisons (rooms.leave inclusion,
    // joined_membership_changed_since) key off this column to detect "did
    // this membership change recently" — leaving it frozen at the row's
    // original insert value means a later transition (join -> leave, a kick,
    // a re-invite, ...) is silently invisible to any client polling
    // incrementally, even though the row's `membership` value is correct.
    if (!record_and_persist(
            store,
            record_statement("update_membership",
                             "UPDATE membership SET membership = $3, stream_ordering = $4 WHERE room_id = $1 AND "
                             "user_id = $2",
                             {
                                 {std::string{room_id},            false},
                                 {std::string{user_id},            false},
                                 {std::string{new_membership},     false},
                                 {std::to_string(stream_ordering), false}
    })))
    {
        log_diagnostic("membership.update.rejected", {
                                                         {"room_id", std::string{room_id},                  false},
                                                         {"user_id", std::string{user_id},                  false},
                                                         {"reason",  "persistence backend rejected update", false}
        });
        return false;
    }
    it->membership = std::string{new_membership};
    it->stream_ordering = stream_ordering;
    log_diagnostic("membership.updated", {
                                             {"room_id",         std::string{room_id},            false},
                                             {"user_id",         std::string{user_id},            false},
                                             {"membership",      std::string{new_membership},     false},
                                             {"stream_ordering", std::to_string(stream_ordering), false}
    });
    return true;
}

[[nodiscard]] auto delete_membership(PersistentStore& store, std::string_view room_id, std::string_view user_id) -> bool
{
    auto const it = std::ranges::find_if(store.memberships, [&](PersistentMembership const& membership) {
        return membership.room_id == room_id && membership.user_id == user_id;
    });
    if (it == store.memberships.end())
    {
        log_diagnostic("membership.delete.rejected", {
                                                         {"room_id", std::string{room_id},   false},
                                                         {"user_id", std::string{user_id},   false},
                                                         {"reason",  "membership not found", false}
        });
        return false;
    }
    if (!record_and_persist(
            store, record_statement("delete_membership", "DELETE FROM membership WHERE room_id = $1 AND user_id = $2",
                                    {public_value(std::string{room_id}), public_value(std::string{user_id})})))
    {
        log_diagnostic("membership.delete.rejected", {
                                                         {"room_id", std::string{room_id},                  false},
                                                         {"user_id", std::string{user_id},                  false},
                                                         {"reason",  "persistence backend rejected delete", false}
        });
        return false;
    }
    store.memberships.erase(it);
    // The erase shifted every later row.
    rebuild_membership_index(store);
    log_diagnostic("membership.deleted",
                   {
                       {"room_id", std::string{room_id}, false},
                       {"user_id", std::string{user_id}, false}
    });
    return true;
}

[[nodiscard]] auto upsert_invite(PersistentStore& store, PersistentInvite invite) -> bool
{
    if (invite_is_over_store_caps(store, invite))
    {
        log_diagnostic("invite.rejected", {
                                              {"room_id", invite.room_id,                          false},
                                              {"user_id", invite.user_id,                          false},
                                              {"reason",  "the user's stored invite limit is met", false}
        });
        return false;
    }
    auto const invite_state_json = serialize_invite_state_events_json(invite.invite_state_events_json);
    if (!invite_state_json.has_value())
    {
        log_diagnostic("invite.rejected", {
                                              {"room_id", invite.room_id,                      false},
                                              {"user_id", invite.user_id,                      false},
                                              {"reason",  "invite state serialization failed", false}
        });
        return false;
    }

    sync_invite_indexes(store);
    auto const existing = find_invite_position(store, invite.room_id, invite.user_id);

    if (!existing.has_value())
    {
        if (!record_and_persist(
                store, record_statement("insert_invite", "INSERT INTO invites VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                                        {public_value(invite.room_id), public_value(invite.user_id),
                                         public_value(invite.sender_user_id), public_value(invite.event_id),
                                         sensitive_value(invite.signed_event_json), sensitive_value(*invite_state_json),
                                         public_value(std::to_string(invite.stream_ordering)),
                                         public_value(invite.resident_server)})))
        {
            log_diagnostic("invite.rejected", {
                                                  {"room_id", invite.room_id,                        false},
                                                  {"user_id", invite.user_id,                        false},
                                                  {"reason",  "persistence backend rejected insert", false}
            });
            return false;
        }
        log_diagnostic("invite.persisted", {
                                               {"room_id",         invite.room_id,                         false},
                                               {"user_id",         invite.user_id,                         false},
                                               {"event_id",        invite.event_id,                        false},
                                               {"stream_ordering", std::to_string(invite.stream_ordering), false}
        });
        append_invite_row(store, std::move(invite));
        return true;
    }

    if (!record_and_persist(
            store, record_statement(
                       "update_invite",
                       "UPDATE invites SET sender_user_id = $3, event_id = $4, signed_event_json = $5, "
                       "invite_state_json = $6, stream_ordering = $7, resident_server = $8 WHERE room_id = "
                       "$1 AND user_id = $2",
                       {public_value(invite.room_id), public_value(invite.user_id), public_value(invite.sender_user_id),
                        public_value(invite.event_id), sensitive_value(invite.signed_event_json),
                        sensitive_value(*invite_state_json), public_value(std::to_string(invite.stream_ordering)),
                        public_value(invite.resident_server)})))
    {
        log_diagnostic("invite.rejected", {
                                              {"room_id", invite.room_id,                        false},
                                              {"user_id", invite.user_id,                        false},
                                              {"reason",  "persistence backend rejected update", false}
        });
        return false;
    }

    log_diagnostic("invite.updated", {
                                         {"room_id",  invite.room_id,  false},
                                         {"user_id",  invite.user_id,  false},
                                         {"event_id", invite.event_id, false}
    });
    replace_invite_row(store, *existing, std::move(invite));
    return true;
}

[[nodiscard]] auto delete_invite(PersistentStore& store, std::string_view room_id, std::string_view user_id) -> bool
{
    sync_invite_indexes(store);
    auto const existing = find_invite_position(store, room_id, user_id);
    if (!existing.has_value())
    {
        return true;
    }

    if (!record_and_persist(store,
                            record_statement("delete_invite", "DELETE FROM invites WHERE room_id = $1 AND user_id = $2",
                                             {public_value(std::string{room_id}), public_value(std::string{user_id})})))
    {
        log_diagnostic("invite.rejected", {
                                              {"room_id", std::string{room_id},                  false},
                                              {"user_id", std::string{user_id},                  false},
                                              {"reason",  "persistence backend rejected delete", false}
        });
        return false;
    }

    erase_invite_row(store, *existing);
    log_diagnostic("invite.deleted",
                   {
                       {"room_id", std::string{room_id}, false},
                       {"user_id", std::string{user_id}, false}
    });
    return true;
}

[[nodiscard]] auto find_invite(PersistentStore const& store, std::string_view room_id, std::string_view user_id)
    -> std::optional<PersistentInvite>
{
    auto const* const row = find_invite_row(store, room_id, user_id);
    return row == nullptr ? std::nullopt : std::optional<PersistentInvite>{*row};
}

[[nodiscard]] auto find_invite_row(PersistentStore const& store, std::string_view room_id, std::string_view user_id)
    -> PersistentInvite const*
{
    auto const position = find_invite_position(store, room_id, user_id);
    return position.has_value() ? &store.invites[*position] : nullptr;
}

namespace
{

    // The limits that are the invite's own: those of the user it is stored for, and of the server that sent it. Nobody
    // else can use them up, so nothing that others hold is ended for them. What a user's invites share is divided
    // between registered domains, whose names cost nothing (ADR-0965).
    [[nodiscard]] auto invite_is_over_own_caps(PersistentStore const& store, PersistentInvite const& invite) -> bool
    {
        auto const& local = store.local_server_name;
        auto const quota_group = invite_quota_group_of(local, invite);
        if (quota_group.empty())
        {
            return false;
        }
        auto const quota_of = [&local](PersistentInvite const& row) {
            return invite_quota_group_of(local, row);
        };
        // The record this one would replace is not counted: a re-sent invite is not one more.
        auto const held_position = find_invite_position(store, invite.room_id, invite.user_id);
        auto const* const held = held_position.has_value() ? &store.invites[*held_position] : nullptr;
        auto const charged = positions_in_group(store.invite_quota_index, store.invites, quota_group, quota_of,
                                                store.invite_rows_examined);
        if (invite_is_knock(invite))
        {
            auto const others = charged.size() - (held != nullptr && quota_of(*held) == quota_group ? 1U : 0U);
            if (store.max_remote_knocks_per_user > 0U && others + 1U > store.max_remote_knocks_per_user)
            {
                return true;
            }
            if (store.max_remote_knock_bytes_per_user == 0U)
            {
                return false;
            }
            // C31: the bytes of the user's other knock records, at most `max_remote_knocks_per_user` rows.
            auto knock_bytes = invite_bytes(invite);
            for (auto const position : charged)
            {
                if (&store.invites[position] != held)
                {
                    knock_bytes += invite_bytes(store.invites[position]);
                }
            }
            return knock_bytes > store.max_remote_knock_bytes_per_user;
        }

        auto const origin_group = invite_origin_group_of(local, invite);
        auto const domain = core::destination_domain(origin_group);
        auto user_count = std::uint64_t{0U};
        auto user_bytes = std::uint64_t{0U};
        auto domain_count = std::uint64_t{0U};
        auto domain_bytes = std::uint64_t{0U};
        for (auto const position : charged)
        {
            auto const& row = store.invites[position];
            if (&row == held)
            {
                continue;
            }
            auto const bytes = invite_bytes(row);
            ++user_count;
            user_bytes += bytes;
            auto const row_origin = invite_origin_group_of(local, row);
            if (row_origin == origin_group || core::destination_domain(row_origin) == domain)
            {
                ++domain_count;
                domain_bytes += bytes;
            }
        }
        auto const incoming_bytes = invite_bytes(invite);
        auto const max_count = std::uint64_t{store.max_remote_invites_per_user};
        auto const max_bytes = store.max_remote_invite_bytes_per_user;
        if ((max_count > 0U && user_count + 1U > max_count) ||
            (max_bytes > 0U && user_bytes + incoming_bytes > max_bytes))
        {
            return true;
        }
        auto const divisor = std::uint64_t{store.remote_invite_origin_share_divisor};
        if (divisor > 0U && ((max_count > 0U && domain_count + 1U > std::max<std::uint64_t>(1U, max_count / divisor)) ||
                             (max_bytes > 0U && domain_bytes + incoming_bytes > max_bytes / divisor)))
        {
            return true;
        }
        if (store.max_remote_invites_per_origin == 0U)
        {
            return false;
        }
        auto const origin_of = [&local](PersistentInvite const& row) {
            return invite_origin_group_of(local, row);
        };
        auto origin_total = store.invite_origin_index.in_step(store.invites.size())
                                ? store.invite_origin_index.count(origin_group)
                                : positions_in_group(store.invite_origin_index, store.invites, origin_group, origin_of,
                                                     store.invite_rows_examined)
                                      .size();
        if (held != nullptr && origin_of(*held) == origin_group)
        {
            --origin_total;
        }
        return origin_total + 1U > store.max_remote_invites_per_origin;
    }

} // namespace

[[nodiscard]] auto invite_is_over_store_caps(PersistentStore const& store, PersistentInvite const& invite) -> bool
{
    if (invite_is_over_own_caps(store, invite))
    {
        return true;
    }
    auto const origin = invite_origin_group_of(store.local_server_name, invite);
    return !origin.empty() &&
           invite_bytes_over_shared_caps(store, find_invite_row(store, invite.room_id, invite.user_id), origin,
                                         invite_bytes(invite));
}

[[nodiscard]] auto plan_remote_invite(PersistentStore& store, PersistentInvite const& invite)
    -> std::optional<std::vector<InviteKey>>
{
    if (invite_is_over_own_caps(store, invite))
    {
        return std::nullopt;
    }
    auto const& local = store.local_server_name;
    auto const origin = invite_origin_group_of(local, invite);
    auto ended = std::vector<InviteKey>{};
    if (origin.empty())
    {
        return ended;
    }
    sync_invite_indexes(store);
    auto const& ledger = store.remote_invite_ledger;
    auto const domain = core::destination_domain(origin);
    auto domains = TrialByteHolders{ledger.domains()};
    auto servers = std::map<std::string, TrialByteHolders>{};
    auto const servers_of = [&](std::string const& name) -> TrialByteHolders& {
        return servers.try_emplace(name, ledger.servers_of(name)).first->second;
    };
    auto total = ledger.total();
    auto const free_row = [&](std::string const& server, std::uint64_t bytes) {
        auto const its_domain = core::destination_domain(server);
        auto& its_servers = servers_of(its_domain);
        its_servers.set(server, its_servers.bytes_of(server) - bytes);
        domains.set(its_domain, domains.bytes_of(its_domain) - bytes);
        total -= bytes;
    };
    auto const held = find_invite_position(store, invite.room_id, invite.user_id);
    if (held.has_value())
    {
        if (auto const held_origin = invite_origin_group_of(local, store.invites[*held]); !held_origin.empty())
        {
            free_row(held_origin, invite_bytes(store.invites[*held]));
        }
    }
    auto const incoming = invite_bytes(invite);
    // The rows of a server that gives, in the order they were stored, and how many of them it gave.
    auto rows = std::map<std::string, std::pair<std::vector<std::size_t>, std::size_t>>{};
    while (true)
    {
        auto const of_server = servers_of(domain).bytes_of(origin) + incoming;
        auto const of_domain = domains.bytes_of(domain) + incoming;
        if (store.max_remote_invite_bytes_per_origin > 0U && of_server > store.max_remote_invite_bytes_per_origin)
        {
            return std::nullopt;
        }
        auto const domain_is_full =
            store.max_remote_invite_bytes_per_domain > 0U && of_domain > store.max_remote_invite_bytes_per_domain;
        auto const all_is_full =
            store.max_remote_invite_bytes_total > 0U && total + incoming > store.max_remote_invite_bytes_total;
        if (!domain_is_full && !all_is_full)
        {
            return ended;
        }
        if (ended.size() == max_invites_ended_for_one)
        {
            return std::nullopt;
        }
        // The largest holder gives, and only while it holds more than the newcomer will: so nobody gives to one who
        // holds as much, and two cannot push each other out in turn.
        auto giver = domain;
        if (auto const largest = domains.largest();
            !domain_is_full && largest.has_value() && largest->first != domain && largest->second > of_domain)
        {
            giver = largest->first;
        }
        auto const server = servers_of(giver).largest();
        if (!server.has_value() || (giver == domain && (server->first == origin || server->second <= of_server)))
        {
            return std::nullopt;
        }
        auto [found, added] = rows.try_emplace(server->first);
        auto& [positions, given] = found->second;
        if (added)
        {
            store.invite_origin_index.for_each(server->first, [&](std::size_t position) {
                positions.push_back(position);
                return positions.size() < max_invites_ended_for_one + std::size_t{1U};
            });
            store.invite_rows_examined.add(positions.size());
        }
        if (given < positions.size() && held.has_value() && positions[given] == *held)
        {
            ++given;
        }
        if (given == positions.size())
        {
            return std::nullopt;
        }
        auto const& row = store.invites[positions[given]];
        ++given;
        free_row(server->first, invite_bytes(row));
        ended.emplace_back(row.room_id, row.user_id);
    }
}

[[nodiscard]] auto remote_invites_of_user(PersistentStore& store, std::string_view user_id) -> std::vector<InviteKey>
{
    sync_invite_indexes(store);
    auto keys = std::vector<InviteKey>{};
    store.invite_quota_index.for_each(composite_key({"remote", user_id}), [&](std::size_t position) {
        keys.emplace_back(store.invites[position].room_id, store.invites[position].user_id);
        return true;
    });
    return keys;
}

[[nodiscard]] auto end_invites(PersistentStore& store, EndedInvites const& ended) -> bool
{
    auto statements = std::vector<PreparedStatement>{};
    if (!append_ended_invites_statements(statements, ended) || !sync_stream_has_write_reserve(store) ||
        !commit_persistent_transaction(store, statements))
    {
        log_diagnostic("invite.end.rejected",
                       {
                           {"count", std::to_string(ended.left.size() + ended.records_only.size()), false}
        });
        return false;
    }
    apply_ended_invites(store, ended);
    return true;
}

auto rebuild_invite_indexes(PersistentStore& store) -> void
{
    // The indexes name a server's invites in the order of the rows, and the first is the one that gives way (ADR-0965).
    // A database gives the rows back in an order of its own.
    std::ranges::stable_sort(store.invites, {}, &PersistentInvite::stream_ordering);
    store.invite_key_index.clear();
    store.invite_quota_index.clear();
    store.invite_origin_index.clear();
    rebuild_invite_byte_ledger(store);
    sync_invite_indexes(store);
}

[[nodiscard]] auto store_room_with_membership(PersistentStore& store, PersistentRoom room,
                                              PersistentMembership membership) -> bool
{
    if (!sync_stream_has_write_reserve(store))
    {
        return false;
    }
    if (room.room_id != membership.room_id || room_exists(store, room.room_id) || membership_exists(store, membership))
    {
        log_diagnostic("room_membership.rejected",
                       {
                           {"room_id", room.room_id,                                       false},
                           {"creator", room.creator_user_id,                               false},
                           {"member",  membership.user_id,                                 false},
                           {"reason",  "room or membership shape is invalid or duplicate", false}
        });
        return false;
    }
    auto const room_statement = record_statement(
        "insert_room", "INSERT INTO rooms (room_id, creator_user_id, directory_public) VALUES ($1, $2, $3)",
        {
            {room.room_id,                             false},
            {room.creator_user_id,                     false},
            {room.directory_public ? "true" : "false", false}
    });
    auto const membership_statement =
        record_statement("insert_membership", "INSERT INTO membership VALUES ($1, $2, $3, $4)",
                         {
                             {membership.room_id,                         false},
                             {membership.user_id,                         false},
                             {membership.membership,                      false},
                             {std::to_string(membership.stream_ordering), false}
    });
    auto const statements = std::vector<PreparedStatement>{room_statement, membership_statement};
    if (!commit_persistent_transaction(store, statements))
    {
        log_diagnostic("room_membership.rejected", {
                                                       {"room_id", room.room_id,                               false},
                                                       {"creator", room.creator_user_id,                       false},
                                                       {"member",  membership.user_id,                         false},
                                                       {"reason",  "persistence backend rejected transaction", false}
        });
        return false;
    }
    log_diagnostic("room_membership.persisted", {
                                                    {"room_id",    room.room_id,          false},
                                                    {"creator",    room.creator_user_id,  false},
                                                    {"member",     membership.user_id,    false},
                                                    {"membership", membership.membership, false}
    });
    store.rooms.push_back(std::move(room));
    store.memberships.push_back(std::move(membership));
    note_membership_row_appended(store);
    return true;
}

auto rebuild_state_transition_index(PersistentStore& store) -> void
{
    store.state_transition_index.clear();
    store.state_transition_index.reserve(store.state_transitions.size() * 2U);
    for (auto index = std::size_t{0U}; index < store.state_transitions.size(); ++index)
    {
        auto const& transition = store.state_transitions[index];
        store.state_transition_index.emplace(state_transition_index_key(transition.room_id, transition.event_type,
                                                                        transition.state_key, transition.event_id),
                                             index);
    }
}

[[nodiscard]] auto find_state_transition(PersistentStore const& store, std::string_view room_id,
                                         std::string_view event_type, std::string_view state_key,
                                         std::string_view event_id) -> PersistentStateTransition const*
{
    auto const iterator =
        store.state_transition_index.find(state_transition_index_key(room_id, event_type, state_key, event_id));
    if (iterator == store.state_transition_index.end())
    {
        return nullptr;
    }
    return &store.state_transitions[iterator->second];
}

namespace
{

    // The key of `state_position_index`: the same NUL-separated form as the transition index. A
    // collision (an ID holding a NUL) only makes a lookup disagree with the row it reaches, which
    // is checked, so it costs a scan and never a wrong answer.
    [[nodiscard]] auto state_position_key(std::string_view room_id, std::string_view event_type,
                                          std::string_view state_key) -> std::string
    {
        auto key = std::string{};
        key.reserve(room_id.size() + event_type.size() + state_key.size() + 2U);
        key.append(room_id);
        key.push_back('\0');
        key.append(event_type);
        key.push_back('\0');
        key.append(state_key);
        return key;
    }

    [[nodiscard]] auto state_row_is(PersistentStateEvent const& row, std::string_view room_id,
                                    std::string_view event_type, std::string_view state_key) -> bool
    {
        return row.room_id == room_id && row.event_type == event_type && row.state_key == state_key;
    }

    // Adds the row just appended to `state` to the indexes, if they were in step before it. If they
    // were not (something edited the vector behind the store's back) they stay out of step, so
    // lookups scan, until the next rebuild.
    auto note_room_state_changed(PersistentStore& store, std::string const& room_id) -> void
    {
        ++store.room_state_revisions[room_id];
    }

    auto note_state_row_appended(PersistentStore& store) -> void
    {
        if (store.state.empty() || store.state_indexed_rows + 1U != store.state.size())
        {
            return;
        }
        auto const position = store.state.size() - 1U;
        auto const& row = store.state[position];
        store.state_position_index.emplace(state_position_key(row.room_id, row.event_type, row.state_key), position);
        store.state_room_index[row.room_id].push_back(position);
        store.state_indexed_rows = store.state.size();
    }

    // The row that holds the key of `wanted`, or the end: through the index while it is in step, else by a scan
    // (ADR-0344). Every writer looks its row up here, once for each stored event.
    [[nodiscard]] auto current_state_row(PersistentStore& store, PersistentStateEvent const& wanted)
        -> std::vector<PersistentStateEvent>::iterator
    {
        if (store.state_indexed_rows == store.state.size())
        {
            store.state_rows_examined.add(1U);
            auto const entry = store.state_position_index.find(
                state_position_key(wanted.room_id, wanted.event_type, wanted.state_key));
            if (entry == store.state_position_index.end())
            {
                return store.state.end();
            }
            if (entry->second < store.state.size() &&
                state_row_is(store.state[entry->second], wanted.room_id, wanted.event_type, wanted.state_key))
            {
                return store.state.begin() + static_cast<std::ptrdiff_t>(entry->second);
            }
        }
        store.state_rows_examined.add(store.state.size());
        return std::ranges::find_if(store.state, [&wanted](PersistentStateEvent const& row) {
            return state_row_is(row, wanted.room_id, wanted.event_type, wanted.state_key);
        });
    }

    // Takes `keys` out of `state`, filling each gap from the end, and leaves the indexes in step (ADR-0615). Only the
    // rooms that lost or moved a row have their position lists rewritten.
    auto remove_state_rows_from_mirror(PersistentStore& store, std::string_view room_id,
                                       std::vector<std::pair<std::string, std::string>> const& keys,
                                       std::uint64_t causing_stream_ordering) -> void
    {
        if (store.state_indexed_rows != store.state.size())
        {
            rebuild_state_index(store);
        }
        auto removed = std::set<std::size_t>{};
        for (auto const& [event_type, state_key] : keys)
        {
            auto const entry = store.state_position_index.find(state_position_key(room_id, event_type, state_key));
            if (entry != store.state_position_index.end())
            {
                store.state_change_log.record(room_id, event_type, state_key, store.state[entry->second].event_id, {},
                                              causing_stream_ordering);
                removed.insert(entry->second);
                store.state_position_index.erase(entry);
            }
        }
        if (removed.empty())
        {
            return;
        }

        auto const kept_rows = store.state.size() - removed.size();
        auto moved = std::unordered_map<std::size_t, std::size_t>{};
        auto touched_rooms = std::unordered_set<std::string>{std::string{room_id}};
        auto gap = removed.begin();
        for (auto position = kept_rows; position < store.state.size(); ++position)
        {
            if (removed.contains(position))
            {
                continue;
            }
            auto& row = store.state[*gap];
            row = std::move(store.state[position]);
            store.state_position_index[state_position_key(row.room_id, row.event_type, row.state_key)] = *gap;
            touched_rooms.insert(row.room_id);
            moved.emplace(position, *gap);
            ++gap;
        }
        store.state.erase(store.state.begin() + static_cast<std::ptrdiff_t>(kept_rows), store.state.end());

        for (auto const& room : touched_rooms)
        {
            auto const entry = store.state_room_index.find(room);
            if (entry == store.state_room_index.end())
            {
                continue;
            }
            auto& positions = entry->second;
            std::erase_if(positions, [&removed](std::size_t position) {
                return removed.contains(position);
            });
            for (auto& position : positions)
            {
                if (auto const to = moved.find(position); to != moved.end())
                {
                    position = to->second;
                }
            }
            std::ranges::sort(positions);
            if (positions.empty())
            {
                store.state_room_index.erase(entry);
            }
        }
        store.state_indexed_rows = store.state.size();
    }

} // namespace

auto prepare_current_state_removal(std::string_view room_id,
                                   std::vector<std::pair<std::string, std::string>> const& keys,
                                   std::vector<MembershipProjection> const& memberships)
    -> std::optional<std::vector<PreparedStatement>>
{
    if (room_id.empty())
    {
        return std::nullopt;
    }
    auto statements = std::vector<PreparedStatement>{};
    for (auto const& [event_type, state_key] : keys)
    {
        statements.push_back(
            record_statement("delete_current_state",
                             "DELETE FROM current_state WHERE room_id = $1 AND event_type = $2 AND state_key = $3",
                             {public_value(room_id), public_value(event_type), public_value(state_key)}));
    }
    for (auto const& projection : memberships)
    {
        if (!membership_projection_is_valid(projection) ||
            !append_membership_projection_statements(statements, room_id, projection))
        {
            return std::nullopt;
        }
    }
    return statements;
}

auto apply_current_state_removal(PersistentStore& store, std::string_view room_id,
                                 std::vector<std::pair<std::string, std::string>> const& keys,
                                 std::vector<MembershipProjection> const& memberships,
                                 std::uint64_t causing_stream_ordering) -> void
{
    if (!keys.empty())
    {
        remove_state_rows_from_mirror(store, room_id, keys, causing_stream_ordering);
        note_room_state_changed(store, std::string{room_id});
    }
    for (auto const& projection : memberships)
    {
        apply_membership_projection(store, room_id, projection);
    }
}

auto remove_current_state_rows(PersistentStore& store, std::string_view room_id,
                               std::vector<std::pair<std::string, std::string>> const& keys,
                               std::vector<MembershipProjection> const& memberships,
                               std::uint64_t causing_stream_ordering) -> bool
{
    auto const statements = prepare_current_state_removal(room_id, keys, memberships);
    if (!statements.has_value() || !commit_persistent_transaction(store, *statements))
    {
        return false;
    }
    apply_current_state_removal(store, room_id, keys, memberships, causing_stream_ordering);
    return true;
}

auto rebuild_state_index(PersistentStore& store) -> void
{
    store.state_position_index.clear();
    store.state_room_index.clear();
    store.state_position_index.reserve(store.state.size());
    for (auto position = std::size_t{0U}; position < store.state.size(); ++position)
    {
        auto const& row = store.state[position];
        store.state_position_index.emplace(state_position_key(row.room_id, row.event_type, row.state_key), position);
        store.state_room_index[row.room_id].push_back(position);
    }
    store.state_indexed_rows = store.state.size();
}

[[nodiscard]] auto find_current_state_event_id(PersistentStore const& store, std::string_view room_id,
                                               std::string_view event_type, std::string_view state_key)
    -> std::optional<std::string>
{
    if (store.state_indexed_rows == store.state.size())
    {
        auto const entry = store.state_position_index.find(state_position_key(room_id, event_type, state_key));
        if (entry == store.state_position_index.end())
        {
            return std::nullopt;
        }
        store.state_rows_examined.add(1U);
        if (entry->second < store.state.size() &&
            state_row_is(store.state[entry->second], room_id, event_type, state_key))
        {
            return store.state[entry->second].event_id;
        }
    }
    store.state_rows_examined.add(store.state.size());
    for (auto const& row : store.state)
    {
        if (state_row_is(row, room_id, event_type, state_key))
        {
            return row.event_id;
        }
    }
    return std::nullopt;
}

auto room_state_revision(PersistentStore const& store, std::string_view room_id) -> std::uint64_t
{
    auto const found = store.room_state_revisions.find(std::string{room_id});
    return found == store.room_state_revisions.end() ? 0U : found->second;
}

auto for_each_room_state_row(PersistentStore const& store, std::string_view room_id,
                             std::function<void(PersistentStateEvent const&)> const& visit) -> void
{
    if (store.state_indexed_rows == store.state.size())
    {
        auto const entry = store.state_room_index.find(std::string{room_id});
        if (entry == store.state_room_index.end())
        {
            return;
        }
        auto const names_the_room = [&](std::size_t position) {
            return position < store.state.size() && store.state[position].room_id == room_id;
        };
        if (std::ranges::all_of(entry->second, names_the_room))
        {
            store.state_rows_examined.add(entry->second.size());
            for (auto const position : entry->second)
            {
                visit(store.state[position]);
            }
            return;
        }
    }
    store.state_rows_examined.add(store.state.size());
    for (auto const& row : store.state)
    {
        if (row.room_id == room_id)
        {
            visit(row);
        }
    }
}

auto rebuild_membership_index(PersistentStore& store) -> void
{
    store.membership_room_index.clear();
    store.membership_user_index.clear();
    for (auto position = std::size_t{0U}; position < store.memberships.size(); ++position)
    {
        store.membership_room_index[store.memberships[position].room_id].push_back(position);
        store.membership_user_index[store.memberships[position].user_id].push_back(position);
    }
    store.membership_indexed_rows = store.memberships.size();
    store.membership_key_index.rebuild(store.memberships, [](PersistentMembership const& membership) {
        return composite_key({membership.room_id, membership.user_id});
    });
}

auto for_each_user_membership_row(PersistentStore const& store, std::string_view user_id,
                                  std::function<void(PersistentMembership const&)> const& visit) -> void
{
    if (store.membership_indexed_rows == store.memberships.size())
    {
        auto const entry = store.membership_user_index.find(std::string{user_id});
        if (entry == store.membership_user_index.end())
        {
            return;
        }
        auto const names_the_user = [&](std::size_t position) {
            return position < store.memberships.size() && store.memberships[position].user_id == user_id;
        };
        if (std::ranges::all_of(entry->second, names_the_user))
        {
            store.membership_rows_examined.add(entry->second.size());
            for (auto const position : entry->second)
            {
                visit(store.memberships[position]);
            }
            return;
        }
    }
    store.membership_rows_examined.add(store.memberships.size());
    for (auto const& row : store.memberships)
    {
        if (row.user_id == user_id)
        {
            visit(row);
        }
    }
}

auto for_each_room_membership_row(PersistentStore const& store, std::string_view room_id,
                                  std::function<void(PersistentMembership const&)> const& visit) -> void
{
    if (store.membership_indexed_rows == store.memberships.size())
    {
        auto const entry = store.membership_room_index.find(std::string{room_id});
        if (entry == store.membership_room_index.end())
        {
            return;
        }
        auto const names_the_room = [&](std::size_t position) {
            return position < store.memberships.size() && store.memberships[position].room_id == room_id;
        };
        if (std::ranges::all_of(entry->second, names_the_room))
        {
            for (auto const position : entry->second)
            {
                visit(store.memberships[position]);
            }
            return;
        }
    }
    for (auto const& row : store.memberships)
    {
        if (row.room_id == room_id)
        {
            visit(row);
        }
    }
}

namespace
{

    struct RedactionShape final
    {
        bool is_redaction{false};
        std::vector<std::string> targets{};
    };

    // CSAZ-11. Whether `json` is an m.room.redaction event and which event IDs it names. A
    // redaction names its target in `redacts` at the top level (room versions before 11) or in
    // `content` (11 and later); both places are recorded, and the redaction reconciler keeps only
    // the one the room version uses. Most events fail the substring test and are never parsed.
    [[nodiscard]] auto redaction_shape_of(std::string_view json) -> RedactionShape
    {
        auto shape = RedactionShape{};
        if (json.find("m.room.redaction") == std::string_view::npos)
        {
            return shape;
        }
        auto const parsed = canonicaljson::parse_lossless(json);
        auto const* object = parsed.error == canonicaljson::ParseError::none
                                 ? std::get_if<canonicaljson::Object>(&parsed.value.storage())
                                 : nullptr;
        if (object == nullptr)
        {
            return shape;
        }
        auto const string_in = [](canonicaljson::Object const& holder, std::string_view key) -> std::string const* {
            for (auto const& member : holder)
            {
                if (member.key == key)
                {
                    return std::get_if<std::string>(&member.value->storage());
                }
            }
            return nullptr;
        };
        auto const* type = string_in(*object, "type");
        if (type == nullptr || *type != "m.room.redaction")
        {
            return shape;
        }
        shape.is_redaction = true;
        if (auto const* top_level = string_in(*object, "redacts"); top_level != nullptr && !top_level->empty())
        {
            shape.targets.push_back(*top_level);
        }
        for (auto const& member : *object)
        {
            if (member.key != "content")
            {
                continue;
            }
            if (auto const* content = std::get_if<canonicaljson::Object>(&member.value->storage()); content != nullptr)
            {
                if (auto const* in_content = string_in(*content, "redacts");
                    in_content != nullptr && !in_content->empty() &&
                    std::ranges::find(shape.targets, *in_content) == shape.targets.end())
                {
                    shape.targets.push_back(*in_content);
                }
            }
        }
        return shape;
    }

    // Records a newly stored event in the redaction bookkeeping. A redaction starts out withheld.
    auto note_event_for_redactions(PersistentStore& store, PersistentEvent const& event) -> void
    {
        auto const shape = redaction_shape_of(event.json);
        if (!shape.is_redaction)
        {
            return;
        }
        store.redactions.withheld.insert(event.event_id);
        for (auto const& target : shape.targets)
        {
            auto& ids = store.redactions.by_target[target];
            if (std::ranges::find(ids, event.event_id) == ids.end())
            {
                ids.push_back(event.event_id);
            }
        }
    }

    auto notify_redaction_observer(PersistentStore& store, std::string const& event_id) -> void
    {
        if (store.redaction_observer)
        {
            store.redaction_observer(store, event_id);
        }
    }

} // namespace

[[nodiscard]] auto store_event(PersistentStore& store, PersistentEvent event) -> bool
{
    if (event_exists(store, event.event_id))
    {
        return false;
    }
    keep_storable_event_relations(event);
    auto statements = std::vector<PreparedStatement>{
        record_statement("insert_event",
                         "INSERT INTO events (event_id, room_id, sender_user_id, json, depth, stream_ordering, status) "
                         "VALUES ($1, $2, $3, $4, $5, $6, $7)",
                         {{event.event_id, false},
                           {event.room_id, false},
                           {event.sender_user_id, false},
                           {event.json, true},
                           {std::to_string(event.depth), false},
                           {std::to_string(event.stream_ordering), false},
                           {event.status, false}}
                         )
    };
    append_event_graph_statements(statements, event);
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    append_event_graph_rows(store, event);
    note_event_for_redactions(store, event);
    auto stored_event_id = event.event_id;
    std::ignore = store.events.insert(std::move(event));
    notify_redaction_observer(store, stored_event_id);
    return true;
}

[[nodiscard]] auto store_state(PersistentStore& store, PersistentStateEvent state,
                               std::uint64_t causing_stream_ordering) -> bool
{
    if (!state_matches_persisted_event(store, state))
    {
        return false;
    }
    auto const existing = current_state_row(store, state);
    // State resolution and repair paths can re-apply a state event that is
    // already current. Treat that as an idempotent no-op.
    if (existing != store.state.end() && existing->event_id == state.event_id)
    {
        return true;
    }
    auto prepared =
        prepare_current_state(std::move(state), existing != store.state.end() ? existing->event_id : std::string{});
    if (!commit_persistent_transaction(store, prepared.statements))
    {
        return false;
    }
    apply_current_state(store, prepared, causing_stream_ordering);
    return true;
}

[[nodiscard]] auto state_matches_stored_event(PersistentStore const& store, PersistentStateEvent const& state) -> bool
{
    return state_matches_persisted_event(store, state);
}

[[nodiscard]] auto prepare_current_state(PersistentStateEvent state, std::string previous_event_id)
    -> PreparedCurrentState
{
    auto statements = std::vector<PreparedStatement>{};
    if (!previous_event_id.empty())
    {
        statements.push_back(record_statement(
            "upsert_state",
            "UPDATE current_state SET event_id = $4 WHERE room_id = $1 AND event_type = $2 AND state_key = $3",
            {
                {state.room_id,    false},
                {state.event_type, false},
                {state.state_key,  false},
                {state.event_id,   false}
        }));
    }
    else
    {
        statements.push_back(record_statement(
            "insert_state", "INSERT INTO current_state VALUES ($1, $2, $3, $4)",
            {
                {state.room_id,    false},
                {state.event_type, false},
                {state.state_key,  false},
                {state.event_id,   false}
        }));
    }
    // ADR-0064 phase B1: state resolution over forward extremities can make
    // an event current again after it was previously superseded (spec
    // requires a resolution that reverts a key to an older event be
    // delivered like any other state change). state_transitions' primary key
    // is (room_id, event_type, state_key, event_id) — the same event_id
    // becoming current a second time is a fresh transition to record, not a
    // duplicate row, so this is an upsert keyed on that same tuple rather
    // than a bare INSERT (which would violate the primary key and silently
    // fail the whole commit the second time any event_id is reactivated).
    statements.push_back(
        record_statement("upsert_state_transition",
                         "INSERT INTO state_transitions (room_id, event_type, state_key, event_id, previous_event_id) "
                         "VALUES ($1, $2, $3, $4, $5) ON CONFLICT (room_id, event_type, state_key, event_id) "
                         "DO UPDATE SET previous_event_id = excluded.previous_event_id",
                         {
                             {state.room_id,     false},
                             {state.event_type,  false},
                             {state.state_key,   false},
                             {state.event_id,    false},
                             {previous_event_id, false}
    }));
    return {std::move(state), std::move(previous_event_id), std::move(statements)};
}

auto apply_current_state(PersistentStore& store, PreparedCurrentState const& prepared,
                         std::uint64_t causing_stream_ordering) -> void
{
    auto const& state = prepared.state;
    note_room_state_changed(store, state.room_id);
    auto const& previous_event_id = prepared.previous_event_id;
    auto const existing = current_state_row(store, state);
    // The value the mirror held, not the one the statement was prepared against: the log chains what clients saw.
    store.state_change_log.record(state.room_id, state.event_type, state.state_key,
                                  existing != store.state.end() ? std::string_view{existing->event_id}
                                                                : std::string_view{},
                                  state.event_id, causing_stream_ordering);
    if (existing != store.state.end())
    {
        existing->event_id = state.event_id;
    }
    else
    {
        store.state.push_back(state);
        note_state_row_appended(store);
    }
    // Mirror the same upsert semantics into the in-memory index: update the
    // existing row in place when this (room, type, key, event_id) tuple was
    // already indexed (a reactivation), rather than pushing a second entry
    // that state_transition_index::emplace would silently ignore, leaving
    // the index pointing at the stale previous_event_id.
    auto const transition_key =
        state_transition_index_key(state.room_id, state.event_type, state.state_key, state.event_id);
    if (auto const index_it = store.state_transition_index.find(transition_key);
        index_it != store.state_transition_index.end() && index_it->second < store.state_transitions.size())
    {
        store.state_transitions[index_it->second].previous_event_id = previous_event_id;
    }
    else
    {
        store.state_transitions.push_back(
            {state.room_id, state.event_type, state.state_key, state.event_id, previous_event_id});
        store.state_transition_index.emplace(transition_key, store.state_transitions.size() - 1U);
    }
}

[[nodiscard]] auto prepare_store_event_with_state(PersistentStore& store, PersistentEvent event,
                                                  std::optional<PersistentStateEvent> state,
                                                  std::optional<MembershipProjection> membership,
                                                  EndedInvites making_room) -> std::optional<PreparedStateUpdate>
{
    if (!sync_stream_has_write_reserve(store))
    {
        return std::nullopt;
    }
    // DB-4: a projection belongs to the member event it is stored with.
    if (membership.has_value() &&
        (!state.has_value() || state->event_type != "m.room.member" || state->state_key != membership->user_id ||
         !membership_projection_is_valid(*membership)))
    {
        log_diagnostic("event_state.rejected",
                       {
                           {"event_id", event.event_id,                                   false},
                           {"room_id",  event.room_id,                                    false},
                           {"reason",   "membership projection does not match the event", false}
        });
        return std::nullopt;
    }
    if (membership.has_value() && projection_is_over_store_caps(store, event.room_id, *membership, making_room))
    {
        log_diagnostic("event_state.rejected", {
                                                   {"event_id", event.event_id,                          false},
                                                   {"room_id",  event.room_id,                           false},
                                                   {"reason",   "the user's stored invite limit is met", false}
        });
        return std::nullopt;
    }
    if (event_exists(store, event.event_id) || (state.has_value() && !state_matches_event(event, *state)))
    {
        log_diagnostic("event_state.rejected", {
                                                   {"event_id",  event.event_id,                                  false},
                                                   {"room_id",   event.room_id,                                   false},
                                                   {"sender",    event.sender_user_id,                            false},
                                                   {"has_state", state.has_value() ? "true" : "false",            false},
                                                   {"reason",    "duplicate event or state does not match event", false}
        });
        return std::nullopt;
    }

    auto update = PreparedStateUpdate{};
    update.event = std::move(event);
    keep_storable_event_relations(update.event);
    update.state = std::move(state);
    if (!append_ended_invites_statements(update.statements, making_room))
    {
        return std::nullopt;
    }
    update.ended_invites = std::move(making_room);
    update.statements.push_back(record_statement("insert_event",
                                                 "INSERT INTO events (event_id, room_id, sender_user_id, json, depth, "
                                                 "stream_ordering, status) VALUES ($1, $2, $3, $4, $5, $6, $7)",
                                                 {
                                                     {update.event.event_id,                        false},
                                                     {update.event.room_id,                         false},
                                                     {update.event.sender_user_id,                  false},
                                                     {update.event.json,                            true },
                                                     {std::to_string(update.event.depth),           false},
                                                     {std::to_string(update.event.stream_ordering), false},
                                                     {update.event.status,                          false}
    }));
    append_event_graph_statements(update.statements, update.event);

    if (update.state.has_value())
    {
        note_room_state_changed(store, update.state->room_id);
        auto const existing = current_state_row(store, *update.state);
        update.state_already_existed = existing != store.state.end();
        // Derive the predecessor from the event's own graph rather than assuming the
        // local arrival-time current_state was the previous event. On forks the two
        // can diverge, and Matrix v1.19's unsigned.replaces_state must describe the
        // event's actual predecessor.
        auto const previous_event_id = find_predecessor_state_event_id(
            store, update.state->room_id, update.state->event_type, update.state->state_key,
            update.event.prev_event_ids, update.event.auth_event_ids);
        if (update.state_already_existed)
        {
            update.statements.push_back(record_statement(
                "upsert_state",
                "UPDATE current_state SET event_id = $4 WHERE room_id = $1 AND event_type = $2 AND state_key = $3",
                {
                    {update.state->room_id,    false},
                    {update.state->event_type, false},
                    {update.state->state_key,  false},
                    {update.state->event_id,   false}
            }));
        }
        else
        {
            update.statements.push_back(record_statement("insert_state",
                                                         "INSERT INTO current_state VALUES ($1, $2, $3, $4)",
                                                         {
                                                             {update.state->room_id,    false},
                                                             {update.state->event_type, false},
                                                             {update.state->state_key,  false},
                                                             {update.state->event_id,   false}
            }));
        }
        update.statements.push_back(record_statement("insert_state_transition",
                                                     "INSERT INTO state_transitions (room_id, event_type, state_key, "
                                                     "event_id, previous_event_id) VALUES ($1, $2, $3, $4, $5)",
                                                     {
                                                         {update.state->room_id,    false},
                                                         {update.state->event_type, false},
                                                         {update.state->state_key,  false},
                                                         {update.state->event_id,   false},
                                                         {previous_event_id,        false}
        }));
        update.previous_event_id = previous_event_id;
    }
    if (membership.has_value())
    {
        if (!append_membership_projection_statements(update.statements, update.event.room_id, *membership))
        {
            return std::nullopt;
        }
        update.membership = std::move(membership);
    }

    return update;
}

auto apply_store_event_with_state(PersistentStore& store, PreparedStateUpdate const& update) -> void
{
    // Idempotent duplicate guard: a concurrent prepare/commit for the same event
    // may have raced us to the backend. If the event is already mirrored in memory,
    // drop this application so the in-memory row and its indexes stay as first stored.
    if (event_exists(store, update.event.event_id))
    {
        return;
    }

    log_diagnostic("event_state.persisted",
                   {
                       {"event_id",        update.event.event_id,                        false},
                       {"room_id",         update.event.room_id,                         false},
                       {"sender",          update.event.sender_user_id,                  false},
                       {"depth",           std::to_string(update.event.depth),           false},
                       {"stream_ordering", std::to_string(update.event.stream_ordering), false},
                       {"has_state",       update.state.has_value() ? "true" : "false",  false}
    });
    append_event_graph_rows(store, update.event);
    std::ignore = store.events.insert(update.event);
    note_event_for_redactions(store, update.event);
    if (update.state.has_value())
    {
        auto const existing = current_state_row(store, *update.state);
        store.state_change_log.record(update.state->room_id, update.state->event_type, update.state->state_key,
                                      existing != store.state.end() ? std::string_view{existing->event_id}
                                                                    : std::string_view{},
                                      update.state->event_id, update.event.stream_ordering);
        if (existing != store.state.end())
        {
            existing->event_id = update.state->event_id;
        }
        else
        {
            store.state.push_back(*update.state);
            note_state_row_appended(store);
        }
        store.state_transitions.push_back({update.state->room_id, update.state->event_type, update.state->state_key,
                                           update.state->event_id, update.previous_event_id});
        store.state_transition_index.emplace(state_transition_index_key(update.state->room_id, update.state->event_type,
                                                                        update.state->state_key,
                                                                        update.state->event_id),
                                             store.state_transitions.size() - 1U);
        // Invariant (ADR-0697): the revision moves after every in-memory change to a room's current state, so no
        // reader can stamp a revision newer than the row it read. Prepare moved it too, but a caller may let readers in
        // between prepare and apply; they read the old row under that revision, and this move makes their stamp stale.
        note_room_state_changed(store, update.state->room_id);
    }
    apply_ended_invites(store, update.ended_invites);
    if (update.membership.has_value())
    {
        apply_membership_projection(store, update.event.room_id, *update.membership);
    }
    // Last, so the observer sees the event with its state already mirrored.
    notify_redaction_observer(store, update.event.event_id);
}

[[nodiscard]] auto store_event_with_state(PersistentStore& store, PersistentEvent event,
                                          std::optional<PersistentStateEvent> state,
                                          std::optional<MembershipProjection> membership, EndedInvites making_room)
    -> bool
{
    auto prepared = prepare_store_event_with_state(store, std::move(event), std::move(state), std::move(membership),
                                                   std::move(making_room));
    if (!prepared.has_value())
    {
        return false;
    }
    if (!commit_persistent_transaction(store, prepared->statements))
    {
        log_diagnostic("event_state.rejected", {
                                                   {"event_id",  prepared->event.event_id,                       false},
                                                   {"room_id",   prepared->event.room_id,                        false},
                                                   {"sender",    prepared->event.sender_user_id,                 false},
                                                   {"has_state", prepared->state.has_value() ? "true" : "false", false},
                                                   {"reason",    "persistence backend rejected transaction",     false}
        });
        return false;
    }
    apply_store_event_with_state(store, *prepared);
    return true;
}

[[nodiscard]] auto prepare_outlier_events_batch(PersistentStore& store, std::vector<PersistentEvent> events)
    -> std::optional<PreparedOutlierBatch>
{
    auto batch = PreparedOutlierBatch{};
    auto seen = std::set<std::string>{};
    for (auto& event : events)
    {
        if (!seen.insert(event.event_id).second)
        {
            continue;
        }
        if (auto const held = store.events.find(event.event_id); held != store.events.end())
        {
            if (held->room_id != event.room_id)
            {
                return std::nullopt;
            }
            continue;
        }
        auto update = prepare_store_event_with_state(store, std::move(event), std::nullopt, std::nullopt);
        if (!update.has_value())
        {
            return std::nullopt;
        }
        batch.statements.insert(batch.statements.end(), update->statements.begin(), update->statements.end());
        batch.updates.push_back(std::move(*update));
    }
    return batch;
}

[[nodiscard]] auto commit_prepared_outlier_batch(PersistentStore& store, PreparedOutlierBatch const& batch) -> bool
{
    if (batch.updates.empty())
    {
        return true;
    }
    if (!commit_persistent_transaction(store, batch.statements))
    {
        log_diagnostic("event_state.batch_rejected",
                       {
                           {"events", std::to_string(batch.updates.size()),       false},
                           {"reason", "persistence backend rejected transaction", false}
        });
        return false;
    }
    return true;
}

auto apply_prepared_outlier_batch(PersistentStore& store, PreparedOutlierBatch const& batch) -> void
{
    for (auto const& update : batch.updates)
    {
        // An event this store came to hold while the transaction was being written was written by a transaction that
        // committed first, or its own commit would have failed on the primary key: it is already in memory.
        if (store.events.find(update.event.event_id) == store.events.end())
        {
            apply_store_event_with_state(store, update);
        }
    }
}

[[nodiscard]] auto store_outlier_events_batch(PersistentStore& store, std::vector<PersistentEvent> events) -> bool
{
    auto batch = prepare_outlier_events_batch(store, std::move(events));
    if (!batch.has_value())
    {
        return false;
    }
    if (!commit_prepared_outlier_batch(store, *batch))
    {
        return false;
    }
    apply_prepared_outlier_batch(store, *batch);
    return true;
}

namespace
{

    // Composite key for (event_type, state_key), used to compare and merge
    // state group rows. Same NUL-separator convention as
    // state_transition_index_key above -- Matrix event type/state key never
    // contain embedded NUL.
    [[nodiscard]] auto state_group_entry_key(std::string_view event_type, std::string_view state_key) -> std::string
    {
        auto key = std::string{};
        key.reserve(event_type.size() + state_key.size() + 1U);
        key.append(event_type);
        key.push_back('\0');
        key.append(state_key);
        return key;
    }

    [[nodiscard]] auto to_state_group_map(std::vector<PersistentStateGroupStateEntry> const& entries)
        -> std::unordered_map<std::string, std::string>
    {
        auto map = std::unordered_map<std::string, std::string>{};
        map.reserve(entries.size());
        for (auto const& entry : entries)
        {
            map.emplace(state_group_entry_key(entry.event_type, entry.state_key), entry.event_id);
        }
        return map;
    }

    [[nodiscard]] auto find_persistent_state_group(PersistentStore const& store, std::string_view state_group_id)
        -> PersistentStateGroup const*
    {
        auto const iterator = store.state_groups.find(state_group_id);
        return iterator == store.state_groups.end() ? nullptr : &*iterator;
    }

    [[nodiscard]] auto event_status_is_valid(std::string_view status) noexcept -> bool
    {
        return status == "accepted" || status == "soft_failed" || status == "rejected" || status == "outlier";
    }

} // namespace

[[nodiscard]] auto find_state_group(PersistentStore const& store, std::string_view state_group_id)
    -> std::optional<PersistentStateGroup>
{
    auto const* group = find_persistent_state_group(store, state_group_id);
    return group == nullptr ? std::nullopt : std::optional<PersistentStateGroup>{*group};
}

[[nodiscard]] auto find_state_group_state_event_id(PersistentStore const& store, std::string_view state_group_id,
                                                   std::string_view event_type, std::string_view state_key)
    -> std::optional<std::string_view>
{
    auto visited = std::unordered_set<std::string_view>{};
    auto current = state_group_id;
    for (auto hops = std::size_t{0U};; ++hops)
    {
        if (!visited.insert(current).second || hops > events::max_state_group_delta_depth)
        {
            return std::nullopt;
        }
        auto const group = store.state_groups.find(current);
        if (group == store.state_groups.end())
        {
            return std::nullopt;
        }
        for (auto const& entry : store.state_group_state.entries_of(current))
        {
            if (entry.event_type == event_type && entry.state_key == state_key)
            {
                return std::string_view{entry.event_id};
            }
        }
        if (!group->parent_state_group_id.has_value())
        {
            return std::string_view{};
        }
        current = *group->parent_state_group_id;
    }
}

[[nodiscard]] auto read_state_group_full_state(PersistentStore const& store, std::string_view state_group_id)
    -> std::optional<std::vector<PersistentStateGroupStateEntry>>
{
    // Walk parent links back to the snapshot, collecting the chain newest
    // (state_group_id itself) first. Bounded to max_state_group_delta_depth + 1
    // groups and cycle-detected; a missing group, a cycle, or an over-long
    // chain fails closed rather than returning partial state.
    auto chain = std::vector<PersistentStateGroup const*>{};
    auto visited = std::unordered_set<std::string>{};
    auto current = std::string{state_group_id};
    for (;;)
    {
        if (!visited.insert(current).second)
        {
            return std::nullopt; // cycle
        }
        auto const* group = find_persistent_state_group(store, current);
        if (group == nullptr)
        {
            return std::nullopt; // missing group
        }
        chain.push_back(group);
        if (!group->parent_state_group_id.has_value())
        {
            break; // reached the snapshot
        }
        if (chain.size() > events::max_state_group_delta_depth)
        {
            return std::nullopt; // over-long chain
        }
        current = *group->parent_state_group_id;
    }

    auto seen = std::unordered_set<std::string>{};
    auto result = std::vector<PersistentStateGroupStateEntry>{};
    for (auto const* group : chain) // newest (target) first, snapshot last
    {
        for (auto const& entry : store.state_group_state.entries_of(group->state_group_id))
        {
            if (seen.insert(state_group_entry_key(entry.event_type, entry.state_key)).second)
            {
                result.push_back(entry);
            }
        }
    }
    return result;
}

[[nodiscard]] auto create_or_reuse_state_group(PersistentStore& store, std::string_view room_id,
                                               std::string_view new_state_group_id,
                                               std::optional<std::string> const& parent_state_group_id,
                                               std::vector<PersistentStateGroupStateEntry> const& full_state)
    -> std::optional<std::string>
{
    auto const prepared = prepare_state_group(store, room_id, new_state_group_id, parent_state_group_id, full_state);
    if (!prepared.has_value())
    {
        return std::nullopt;
    }
    if (!commit_persistent_transaction(store, prepared->statements))
    {
        return std::nullopt;
    }
    apply_state_group(store, *prepared);
    return prepared->state_group_id;
}

namespace
{

    // The group for `full_state` as a delta of `parent`, whose full state is `parent_state`; a snapshot without one.
    [[nodiscard]] auto state_group_on(PersistentStateGroup const* parent,
                                      std::vector<PersistentStateGroupStateEntry> const& parent_state,
                                      std::string_view room_id, std::string_view new_state_group_id,
                                      std::vector<PersistentStateGroupStateEntry> const& full_state)
        -> PreparedStateGroup
    {
        auto const requested_map = to_state_group_map(full_state);
        auto const parent_map = to_state_group_map(parent_state);
        if (parent != nullptr && requested_map == parent_map)
        {
            // Unchanged: reuse the parent group, writing nothing.
            auto reused = PreparedStateGroup{};
            reused.state_group_id = parent->state_group_id;
            return reused;
        }
        auto write_snapshot = parent == nullptr || (parent->delta_depth + 1U) > events::max_state_group_delta_depth;
        if (!write_snapshot)
        {
            for (auto const& parent_entry : parent_map)
            {
                if (!requested_map.contains(parent_entry.first))
                {
                    write_snapshot = true; // deltas never encode deletions
                    break;
                }
            }
        }

        auto rows_to_persist = std::vector<PersistentStateGroupStateEntry>{};
        if (write_snapshot)
        {
            rows_to_persist = full_state;
        }
        else
        {
            for (auto const& entry : full_state)
            {
                auto const key = state_group_entry_key(entry.event_type, entry.state_key);
                auto const parent_it = parent_map.find(key);
                if (parent_it == parent_map.end() || parent_it->second != entry.event_id)
                {
                    rows_to_persist.push_back(entry);
                }
            }
        }

        auto const new_depth = write_snapshot ? std::uint32_t{0U} : parent->delta_depth + 1U;
        auto const parent_id = write_snapshot ? std::nullopt : std::optional<std::string>{parent->state_group_id};

        auto prepared = PreparedStateGroup{};
        prepared.state_group_id = std::string{new_state_group_id};
        prepared.group =
            PersistentStateGroup{std::string{new_state_group_id}, std::string{room_id}, parent_id, new_depth};
        prepared.statements.push_back(record_statement(
            "insert_state_group",
            "INSERT INTO state_groups (state_group_id, room_id, parent_state_group_id, delta_depth) "
            "VALUES ($1, $2, $3, $4)",
            {public_value(new_state_group_id), public_value(room_id), public_value(parent_id.value_or(std::string{})),
             public_value(std::to_string(new_depth))}));
        for (auto row : rows_to_persist)
        {
            prepared.statements.push_back(
                record_statement("insert_state_group_state", "INSERT INTO state_group_state VALUES ($1, $2, $3, $4)",
                                 {public_value(new_state_group_id), public_value(row.event_type),
                                  public_value(row.state_key), public_value(row.event_id)}));
            row.state_group_id = std::string{new_state_group_id};
            prepared.rows.push_back(std::move(row));
        }
        return prepared;
    }

} // namespace

[[nodiscard]] auto prepare_state_group(PersistentStore const& store, std::string_view room_id,
                                       std::string_view new_state_group_id,
                                       std::optional<std::string> const& parent_state_group_id,
                                       std::vector<PersistentStateGroupStateEntry> const& full_state)
    -> std::optional<PreparedStateGroup>
{
    if (!parent_state_group_id.has_value())
    {
        return state_group_on(nullptr, {}, room_id, new_state_group_id, full_state);
    }
    auto const* parent = find_persistent_state_group(store, *parent_state_group_id);
    auto const parent_state = read_state_group_full_state(store, *parent_state_group_id);
    if (parent == nullptr || !parent_state.has_value())
    {
        return std::nullopt; // fail closed: cannot verify the parent
    }
    return state_group_on(parent, *parent_state, room_id, new_state_group_id, full_state);
}

[[nodiscard]] auto prepare_state_group(PersistentStateGroup const& parent,
                                       std::vector<PersistentStateGroupStateEntry> const& parent_state,
                                       std::string_view new_state_group_id,
                                       std::vector<PersistentStateGroupStateEntry> const& full_state)
    -> PreparedStateGroup
{
    return state_group_on(&parent, parent_state, parent.room_id, new_state_group_id, full_state);
}

auto apply_state_group(PersistentStore& store, PreparedStateGroup const& prepared) -> void
{
    if (!prepared.group.has_value())
    {
        return; // the parent was reused
    }
    std::ignore = store.state_groups.insert(*prepared.group);
    store.state_group_state.insert_all(prepared.rows);
}

[[nodiscard]] auto set_event_state_group(PersistentStore& store, std::string_view event_id,
                                         std::string_view state_group_id) -> bool
{
    auto statement = prepare_event_state_group(event_id, state_group_id);
    if (!statement.has_value() || !record_and_persist(store, std::move(*statement)))
    {
        return false;
    }
    apply_event_state_group(store, event_id, state_group_id);
    return true;
}

[[nodiscard]] auto prepare_event_state_group(std::string_view event_id, std::string_view state_group_id)
    -> std::optional<PreparedStatement>
{
    if (event_id.empty() || state_group_id.empty())
    {
        return std::nullopt;
    }
    return record_statement("upsert_event_state_group",
                            "INSERT INTO event_state_groups VALUES ($1, $2) ON CONFLICT "
                            "(event_id) DO UPDATE SET state_group_id = $2",
                            {public_value(event_id), public_value(state_group_id)});
}

auto apply_event_state_group(PersistentStore& store, std::string_view event_id, std::string_view state_group_id) -> void
{
    store.event_state_groups.assign(event_id, state_group_id);
    // A redaction is judged on the state before it (ADR-0586), which exists only from here: the observer's
    // call when the event was stored came too early for every path that stores the event and then the mapping.
    notify_redaction_observer(store, std::string{event_id});
}

[[nodiscard]] auto find_event_state_group(PersistentStore const& store, std::string_view event_id)
    -> std::optional<std::string>
{
    auto const group_id = store.event_state_groups.state_group_of(event_id);
    return group_id.has_value() ? std::optional<std::string>{std::string{*group_id}} : std::nullopt;
}

[[nodiscard]] auto update_forward_extremities(PersistentStore& store, std::string_view room_id,
                                              std::string_view event_id, std::vector<std::string> const& prev_event_ids,
                                              bool accepted) -> bool
{
    if (!accepted)
    {
        return true; // soft-failed/rejected events never touch extremities
    }
    if (room_id.empty() || event_id.empty())
    {
        return false;
    }
    if (!commit_persistent_transaction(store, prepare_forward_extremities_update(room_id, event_id, prev_event_ids)))
    {
        return false;
    }
    apply_forward_extremities_update(store, room_id, event_id, prev_event_ids);
    return true;
}

[[nodiscard]] auto prepare_forward_extremities_update(std::string_view room_id, std::string_view event_id,
                                                      std::vector<std::string> const& replaced_event_ids)
    -> std::vector<PreparedStatement>
{
    if (room_id.empty() || event_id.empty())
    {
        return {};
    }
    auto statements = std::vector<PreparedStatement>{};
    // In one order, so that two transactions that replace the same tips never wait for each other's row (ADR-0952).
    auto in_order = replaced_event_ids;
    std::ranges::sort(in_order);
    for (auto const& replaced_event_id : in_order)
    {
        statements.push_back(record_statement("delete_forward_extremity",
                                              "DELETE FROM forward_extremities WHERE room_id = $1 AND event_id = $2",
                                              {public_value(room_id), public_value(replaced_event_id)}));
    }
    statements.push_back(
        record_statement("insert_forward_extremity",
                         "INSERT INTO forward_extremities VALUES ($1, $2) ON CONFLICT (room_id, event_id) DO NOTHING",
                         {public_value(room_id), public_value(event_id)}));
    return statements;
}

auto apply_forward_extremities_update(PersistentStore& store, std::string_view room_id, std::string_view event_id,
                                      std::vector<std::string> const& replaced_event_ids) -> void
{
    for (auto const& replaced_event_id : replaced_event_ids)
    {
        std::ignore = store.forward_extremities.erase(room_id, replaced_event_id);
    }
    auto const event = store.events.find(event_id);
    std::ignore =
        store.forward_extremities.insert({std::string{room_id}, std::string{event_id}},
                                         event == store.events.end() ? std::string_view{} : event->sender_user_id);
}

auto rebuild_forward_extremity_servers(PersistentStore& store) -> void
{
    store.forward_extremities.recount_servers([&store](std::string_view event_id) {
        auto const event = store.events.find(event_id);
        return event == store.events.end() ? std::string{} : event->sender_user_id;
    });
}

[[nodiscard]] auto find_forward_extremities(PersistentStore const& store, std::string_view room_id)
    -> std::vector<std::string>
{
    return store.forward_extremities.tips_of_room(room_id);
}

[[nodiscard]] auto prepare_event_status(PersistentStore const& store, std::string_view event_id,
                                        std::string_view status) -> std::optional<PreparedStatement>
{
    if (!event_status_is_valid(status) || !store.events.contains(event_id))
    {
        return std::nullopt;
    }
    return record_statement("update_event_status", "UPDATE events SET status = $2 WHERE event_id = $1",
                            {public_value(event_id), public_value(status)});
}

auto apply_event_status(PersistentStore& store, std::string_view event_id, std::string_view status) -> void
{
    auto const existing = store.events.find(event_id);
    if (existing == store.events.end())
    {
        return;
    }
    // A resolution reads an event's status, so what it came to may no longer hold (ADR-0600).
    store.resolved_state_memo.forget_room(existing->room_id);
    store.state_before_memo.forget_room(existing->room_id);
    note_room_state_changed(store, existing->room_id);
    store.events.modify(existing, [status](PersistentEvent& event) {
        event.status = std::string{status};
    });
}

[[nodiscard]] auto set_event_status(PersistentStore& store, std::string_view event_id, std::string_view status) -> bool
{
    auto statement = prepare_event_status(store, event_id, status);
    if (!statement.has_value() || !record_and_persist(store, std::move(*statement)))
    {
        return false;
    }
    apply_event_status(store, event_id, status);
    return true;
}

auto rebuild_redaction_state(PersistentStore& store) -> void
{
    store.redactions = RedactionState{};
    for (auto const& event : store.events)
    {
        note_event_for_redactions(store, event);
    }
}

[[nodiscard]] auto redactions_naming(PersistentStore const& store, std::string_view target_event_id)
    -> std::vector<std::string>
{
    auto const it = store.redactions.by_target.find(std::string{target_event_id});
    return it == store.redactions.by_target.end() ? std::vector<std::string>{} : it->second;
}

[[nodiscard]] auto redaction_is_withheld(PersistentStore const& store, std::string_view event_id) -> bool
{
    return store.redactions.withheld.contains(std::string{event_id});
}

[[nodiscard]] auto applied_redaction_of(PersistentStore const& store, std::string_view target_event_id)
    -> std::optional<std::string>
{
    auto const it = store.redactions.applied_by_target.find(std::string{target_event_id});
    if (it == store.redactions.applied_by_target.end())
    {
        return std::nullopt;
    }
    return it->second;
}

auto mark_redaction_applied(PersistentStore& store, std::string_view redaction_event_id,
                            std::string_view target_event_id) -> void
{
    store.redactions.withheld.erase(std::string{redaction_event_id});
    store.redactions.applied_by_target.try_emplace(std::string{target_event_id}, std::string{redaction_event_id});
}

[[nodiscard]] auto replace_event_json(PersistentStore& store, std::string_view event_id, std::string json) -> bool
{
    auto const existing = store.events.find(event_id);
    if (existing == store.events.end())
    {
        return false;
    }
    if (!record_and_persist(store,
                            record_statement("update_event_json", "UPDATE events SET json = $2 WHERE event_id = $1",
                                             {
                                                 public_value(event_id), {json, true}
    })))
    {
        return false;
    }
    // A resolution reads an event's JSON, so what it came to may no longer hold (ADR-0600).
    store.resolved_state_memo.forget_room(existing->room_id);
    store.state_before_memo.forget_room(existing->room_id);
    note_room_state_changed(store, existing->room_id);
    store.events.modify(existing, [&json](PersistentEvent& event) {
        event.json = std::move(json);
    });
    return true;
}

[[nodiscard]] auto find_event_status(PersistentStore const& store, std::string_view event_id)
    -> std::optional<std::string>
{
    auto const existing = store.events.find(event_id);
    return existing == store.events.end() ? std::nullopt : std::optional<std::string>{existing->status};
}

[[nodiscard]] auto store_device_key(PersistentStore& store, PersistentDeviceKey key) -> bool
{
    if (!key_payload_is_valid(key.json))
    {
        return false;
    }
    if (!record_and_persist(
            store,
            record_statement(
                "upsert_device_key",
                "INSERT INTO device_keys VALUES ($1, $2, $3) ON CONFLICT (user_id, device_id) DO UPDATE SET json = $3",
                {public_value(key.user_id), public_value(key.device_id), sensitive_value(key.json)})))
    {
        return false;
    }
    sync_device_key_index(store);
    if (auto const existing = find_in_group(
            store.device_key_user_index, store.device_keys, key.user_id, device_key_group_of,
            [&key](PersistentDeviceKey const& current) {
                return current.device_id == key.device_id;
            },
            store.device_table_rows_examined);
        existing.has_value())
    {
        store.device_keys[*existing].json = std::move(key.json);
        return true;
    }
    store.device_keys.push_back(std::move(key));
    store.device_key_user_index.note_appended(store.device_keys.size(), store.device_keys.back().user_id);
    return true;
}

[[nodiscard]] auto find_device_key(PersistentStore const& store, std::string_view user_id, std::string_view device_id)
    -> std::optional<PersistentDeviceKey>
{
    auto const existing = find_in_group(
        store.device_key_user_index, store.device_keys, std::string{user_id}, device_key_group_of,
        [device_id](PersistentDeviceKey const& key) {
            return key.device_id == device_id;
        },
        store.device_table_rows_examined);
    return existing.has_value() ? std::optional<PersistentDeviceKey>{store.device_keys[*existing]} : std::nullopt;
}

[[nodiscard]] auto store_uploaded_keys(PersistentStore& store, std::vector<PersistentOneTimeKey> one_time_keys,
                                       std::vector<PersistentFallbackKey> fallback_keys) -> bool
{
    auto const is_storable = [](auto const& key) {
        return key_payload_is_valid(key.json) && !key.key_id.empty();
    };
    if (!std::ranges::all_of(one_time_keys, is_storable) || !std::ranges::all_of(fallback_keys, is_storable))
    {
        return false;
    }
    sync_one_time_key_index(store);
    sync_fallback_key_index(store);
    // Spec v1.19 (POST /keys/upload, `fallback_keys`): "There can only be at
    // most one key per algorithm uploaded, and the server will only persist
    // one key per algorithm." A fallback key of algorithm A therefore replaces
    // every other fallback key of A held for the same user and device (the
    // algorithm is the key id up to and including its first ':'). Of two in one
    // batch the later one is kept.
    auto const algorithm_group_of = [](PersistentFallbackKey const& key) {
        return composite_key({key.user_id, key.device_id, fallback_key_algorithm(key.key_id)});
    };
    auto kept_algorithms = std::set<std::string>{};
    auto kept_fallback_keys = std::vector<PersistentFallbackKey>{};
    for (auto& key : std::views::reverse(fallback_keys))
    {
        if (kept_algorithms.insert(algorithm_group_of(key)).second)
        {
            kept_fallback_keys.push_back(std::move(key));
        }
    }
    std::ranges::reverse(kept_fallback_keys);

    // The deletes and the inserts commit as one transaction, so a failure leaves every earlier key in place, and the
    // in-memory mirror changes only afterwards (ADR-0901).
    auto statements = std::vector<PreparedStatement>{};
    for (auto const& key : one_time_keys)
    {
        statements.push_back(record_statement("upsert_one_time_key",
                                              "INSERT INTO one_time_keys VALUES ($1, $2, $3, $4) ON CONFLICT (user_id, "
                                              "device_id, key_id) DO UPDATE SET json = $4",
                                              {public_value(key.user_id), public_value(key.device_id),
                                               public_value(key.key_id), sensitive_value(key.json)}));
    }
    auto const is_superseded_by = [&algorithm_group_of](PersistentFallbackKey const& current,
                                                        PersistentFallbackKey const& key) {
        return current.key_id != key.key_id && algorithm_group_of(current) == algorithm_group_of(key);
    };
    for (auto const& key : kept_fallback_keys)
    {
        for (auto const position :
             positions_in_group(store.fallback_key_device_index, store.fallback_keys, fallback_key_group_of(key),
                                fallback_key_group_of, store.key_rows_examined))
        {
            auto const& current = store.fallback_keys[position];
            if (is_superseded_by(current, key))
            {
                statements.push_back(record_statement(
                    "delete_superseded_fallback_key",
                    "DELETE FROM fallback_keys WHERE user_id = $1 AND device_id = $2 "
                    "AND key_id = $3",
                    {public_value(current.user_id), public_value(current.device_id), public_value(current.key_id)}));
            }
        }
        statements.push_back(record_statement("upsert_fallback_key",
                                              "INSERT INTO fallback_keys VALUES ($1, $2, $3, $4) ON CONFLICT (user_id, "
                                              "device_id, key_id) DO UPDATE SET json = $4",
                                              {public_value(key.user_id), public_value(key.device_id),
                                               public_value(key.key_id), sensitive_value(key.json)}));
    }
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }

    // Replaces the row that has the key's ID, or appends it.
    auto const mirror = [&store](auto& rows, RowGroupIndex& index, auto key, auto group_of) {
        auto const existing = find_in_group(
            index, rows, group_of(key), group_of,
            [&key](auto const& current) {
                return current.key_id == key.key_id;
            },
            store.key_rows_examined);
        if (existing.has_value())
        {
            rows[*existing].json = std::move(key.json);
            return;
        }
        rows.push_back(std::move(key));
        index.note_appended(rows.size(), group_of(rows.back()));
    };
    for (auto& key : one_time_keys)
    {
        mirror(store.one_time_keys, store.one_time_key_device_index, std::move(key), one_time_key_group_of);
    }
    for (auto& key : kept_fallback_keys)
    {
        erase_from_group(
            store.fallback_keys, store.fallback_key_device_index, fallback_key_group_of(key), fallback_key_group_of,
            [&](PersistentFallbackKey const& current) {
                return is_superseded_by(current, key);
            },
            store.key_rows_examined);
        mirror(store.fallback_keys, store.fallback_key_device_index, std::move(key), fallback_key_group_of);
    }
    return true;
}

[[nodiscard]] auto store_one_time_key(PersistentStore& store, PersistentOneTimeKey key) -> bool
{
    auto keys = std::vector<PersistentOneTimeKey>{};
    keys.push_back(std::move(key));
    return store_uploaded_keys(store, std::move(keys), {});
}

[[nodiscard]] auto claim_one_time_keys(PersistentStore& store, std::vector<OneTimeKeyClaim> const& claims)
    -> std::optional<std::vector<std::optional<PersistentOneTimeKey>>>
{
    sync_one_time_key_index(store);
    auto claimed = std::vector<std::optional<PersistentOneTimeKey>>(claims.size());
    auto statements = std::vector<PreparedStatement>{};
    auto taken = std::set<std::size_t>{};
    for (auto index = std::size_t{0U}; index < claims.size(); ++index)
    {
        auto const& claim = claims[index];
        auto const prefix = claim.algorithm + ':';
        auto const position = find_in_group(
            store.one_time_key_device_index, store.one_time_keys, composite_key({claim.user_id, claim.device_id}),
            one_time_key_group_of,
            [&](PersistentOneTimeKey const& key) {
                // `key` is a row of the vector. No two claims of one batch may be given the same row.
                return (claim.algorithm.empty() || key.key_id.starts_with(prefix)) &&
                       !taken.contains(static_cast<std::size_t>(&key - store.one_time_keys.data()));
            },
            store.key_rows_examined);
        if (!position.has_value())
        {
            continue;
        }
        taken.insert(*position);
        auto const& key = store.one_time_keys[*position];
        statements.push_back(
            record_statement("delete_one_time_key",
                             "DELETE FROM one_time_keys WHERE user_id = $1 AND device_id = $2 "
                             "AND key_id = $3",
                             {public_value(key.user_id), public_value(key.device_id), public_value(key.key_id)}));
        claimed[index] = key;
    }
    if (statements.empty())
    {
        return claimed;
    }
    if (!commit_persistent_transaction(store, statements))
    {
        // A key handed out while its row stays stored could be handed out again, so none is.
        return std::nullopt;
    }
    // The last row moves into the gap, so a claim costs the device's own keys however many the server holds. Highest
    // position first, so the row that moves is never one still to be erased.
    for (auto const position : std::views::reverse(taken))
    {
        erase_row_swap(store.one_time_keys, store.one_time_key_device_index, position, one_time_key_group_of);
    }
    return claimed;
}

[[nodiscard]] auto claim_one_time_key(PersistentStore& store, std::string_view user_id, std::string_view device_id,
                                      std::string_view algorithm) -> std::optional<PersistentOneTimeKey>
{
    auto claims = std::vector<OneTimeKeyClaim>{};
    claims.push_back({std::string{user_id}, std::string{device_id}, std::string{algorithm}});
    auto claimed = claim_one_time_keys(store, claims);
    return claimed.has_value() ? std::move(claimed->front()) : std::nullopt;
}

[[nodiscard]] auto fallback_key_algorithm(std::string_view key_id) noexcept -> std::string_view
{
    auto const colon = key_id.find(':');
    return colon == std::string_view::npos ? key_id : key_id.substr(0U, colon + 1U);
}

[[nodiscard]] auto store_fallback_key(PersistentStore& store, PersistentFallbackKey key) -> bool
{
    auto keys = std::vector<PersistentFallbackKey>{};
    keys.push_back(std::move(key));
    return store_uploaded_keys(store, {}, std::move(keys));
}

[[nodiscard]] auto find_fallback_key(PersistentStore const& store, std::string_view user_id, std::string_view device_id,
                                     std::string_view algorithm) -> std::optional<PersistentFallbackKey>
{
    auto const prefix = std::string{algorithm} + ':';
    auto const existing = find_in_group(
        store.fallback_key_device_index, store.fallback_keys, composite_key({user_id, device_id}),
        fallback_key_group_of,
        [algorithm, &prefix](PersistentFallbackKey const& key) {
            return algorithm.empty() || key.key_id.starts_with(prefix);
        },
        store.key_rows_examined);
    return existing.has_value() ? std::optional<PersistentFallbackKey>{store.fallback_keys[*existing]} : std::nullopt;
}

[[nodiscard]] auto store_cross_signing_key(PersistentStore& store, PersistentCrossSigningKey key) -> bool
{
    if (!key_payload_is_valid(key.json) || key.key_type.empty())
    {
        return false;
    }
    if (!record_and_persist(
            store,
            record_statement(
                "upsert_cross_signing_key",
                "INSERT INTO cross_signing_keys VALUES ($1, $2, $3) ON CONFLICT (user_id, key_type) DO UPDATE SET json "
                "= $3",
                {public_value(key.user_id), public_value(key.key_type), sensitive_value(key.json)})))
    {
        return false;
    }
    sync_cross_signing_key_index(store);
    if (auto const existing = find_in_group(
            store.cross_signing_key_user_index, store.cross_signing_keys, key.user_id, cross_signing_key_group_of,
            [&key](PersistentCrossSigningKey const& current) {
                return current.key_type == key.key_type;
            },
            store.key_rows_examined);
        existing.has_value())
    {
        store.cross_signing_keys[*existing].json = std::move(key.json);
        return true;
    }
    store.cross_signing_keys.push_back(std::move(key));
    store.cross_signing_key_user_index.note_appended(store.cross_signing_keys.size(),
                                                     store.cross_signing_keys.back().user_id);
    return true;
}

[[nodiscard]] auto store_cross_signing_keys(PersistentStore& store, std::vector<PersistentCrossSigningKey> keys) -> bool
{
    auto statements = std::vector<PreparedStatement>{};
    statements.reserve(keys.size());
    for (auto const& key : keys)
    {
        if (!key_payload_is_valid(key.json) || key.key_type.empty())
        {
            return false;
        }
        statements.push_back(record_statement(
            "upsert_cross_signing_key",
            "INSERT INTO cross_signing_keys VALUES ($1, $2, $3) ON CONFLICT (user_id, key_type) DO UPDATE SET json "
            "= $3",
            {public_value(key.user_id), public_value(key.key_type), sensitive_value(key.json)}));
    }
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    sync_cross_signing_key_index(store);
    for (auto& key : keys)
    {
        if (auto const existing = find_in_group(
                store.cross_signing_key_user_index, store.cross_signing_keys, key.user_id, cross_signing_key_group_of,
                [&key](PersistentCrossSigningKey const& current) {
                    return current.key_type == key.key_type;
                },
                store.key_rows_examined);
            existing.has_value())
        {
            store.cross_signing_keys[*existing].json = std::move(key.json);
        }
        else
        {
            store.cross_signing_keys.push_back(std::move(key));
            store.cross_signing_key_user_index.note_appended(store.cross_signing_keys.size(),
                                                             store.cross_signing_keys.back().user_id);
        }
    }
    return true;
}

auto rebuild_key_signature_index(PersistentStore& store) -> void
{
    store.key_signature_target_index.clear();
    for (auto position = std::size_t{0U}; position < store.key_signatures.size(); ++position)
    {
        store.key_signature_target_index[store.key_signatures[position].target_user_id].push_back(position);
    }
    store.key_signature_indexed_rows = store.key_signatures.size();
    store.key_signature_key_index.rebuild(store.key_signatures, key_signature_key_of);
    store.key_signature_signer_index.rebuild(store.key_signatures, key_signature_signer_of);
    store.key_signature_target_key_index.rebuild(store.key_signatures, key_signature_target_key_of);
}

[[nodiscard]] auto key_signatures_for_target(PersistentStore const& store, std::string_view target_user_id)
    -> std::vector<std::reference_wrapper<PersistentKeySignature const>>
{
    auto matches = std::vector<std::reference_wrapper<PersistentKeySignature const>>{};
    if (store.key_signature_indexed_rows == store.key_signatures.size())
    {
        auto const entry = store.key_signature_target_index.find(std::string{target_user_id});
        if (entry == store.key_signature_target_index.end())
        {
            return matches;
        }
        auto consistent = true;
        for (auto const position : entry->second)
        {
            if (position >= store.key_signatures.size() ||
                store.key_signatures[position].target_user_id != target_user_id)
            {
                consistent = false;
                break;
            }
            matches.emplace_back(store.key_signatures[position]);
        }
        if (consistent)
        {
            return matches;
        }
        matches.clear();
    }
    for (auto const& row : store.key_signatures)
    {
        if (row.target_user_id == target_user_id)
        {
            matches.emplace_back(row);
        }
    }
    return matches;
}

[[nodiscard]] auto store_key_signature(PersistentStore& store, PersistentKeySignature signature) -> bool
{
    return store_key_signatures(store, std::vector<PersistentKeySignature>{std::move(signature)});
}

[[nodiscard]] auto holds_key_signatures(PersistentStore const& store,
                                        std::span<PersistentKeySignature const> signatures) -> bool
{
    if (!key_signature_indexes_in_step(store))
    {
        return signatures.empty();
    }
    return std::ranges::all_of(signatures, [&store](PersistentKeySignature const& signature) {
        auto const key = key_signature_key_of(signature);
        auto const held = store.key_signature_key_index.find(key);
        return held.has_value() && *held < store.key_signatures.size() &&
               key_signature_key_of(store.key_signatures[*held]) == key &&
               store.key_signatures[*held].json == signature.json;
    });
}

[[nodiscard]] auto store_key_signatures(PersistentStore& store, std::vector<PersistentKeySignature> signatures) -> bool
{
    auto all_accepted = true;
    std::erase_if(signatures, [&all_accepted](PersistentKeySignature const& signature) {
        auto const refused = !key_payload_is_valid(signature.json) || signature.target_device_id.empty();
        all_accepted = all_accepted && !refused;
        return refused;
    });
    if (signatures.empty())
    {
        return all_accepted;
    }
    // One transaction for the whole upload (run-3 C14): a commit per signature was most of the cost.
    auto statements = std::vector<PreparedStatement>{};
    statements.reserve(signatures.size());
    for (auto const& signature : signatures)
    {
        statements.push_back(
            record_statement("upsert_key_signature",
                             "INSERT INTO key_signatures VALUES ($1, $2, $3, $4) ON CONFLICT (signer_user_id, "
                             "target_user_id, target_device_id) DO UPDATE SET json = $4",
                             {public_value(signature.signer_user_id), public_value(signature.target_user_id),
                              public_value(signature.target_device_id), sensitive_value(signature.json)}));
    }
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    // A stale index (rows pushed directly) is rebuilt first, so every lookup below is exact.
    if (!key_signature_indexes_in_step(store))
    {
        rebuild_key_signature_index(store);
    }
    for (auto& signature : signatures)
    {
        auto const key = key_signature_key_of(signature);
        if (auto const existing = store.key_signature_key_index.find(key);
            existing.has_value() && *existing < store.key_signatures.size() &&
            key_signature_key_of(store.key_signatures[*existing]) == key)
        {
            // Updated in place: the row keeps its position, so every index stays valid.
            store.key_signatures[*existing].json = std::move(signature.json);
            continue;
        }
        store.key_signatures.push_back(std::move(signature));
        auto const& added = store.key_signatures.back();
        store.key_signature_target_index[added.target_user_id].push_back(store.key_signatures.size() - 1U);
        store.key_signature_indexed_rows = store.key_signatures.size();
        store.key_signature_key_index.note_appended(store.key_signatures.size(), key_signature_key_of(added));
        store.key_signature_signer_index.note_appended(store.key_signatures.size(), added.signer_user_id);
        store.key_signature_target_key_index.note_appended(store.key_signatures.size(),
                                                           key_signature_target_key_of(added));
    }
    return all_accepted;
}

auto for_each_signer_key_signature(PersistentStore const& store, std::string_view signer_user_id,
                                   std::function<bool(PersistentKeySignature const&)> const& visit) -> void
{
    for (auto const position :
         positions_in_group(store.key_signature_signer_index, store.key_signatures, std::string{signer_user_id},
                            key_signature_signer_of, store.key_rows_examined))
    {
        if (!visit(store.key_signatures[position]))
        {
            return;
        }
    }
}

[[nodiscard]] auto key_signatures_for_target_key(PersistentStore const& store, std::string_view target_user_id,
                                                 std::string_view target_key_id)
    -> std::vector<std::reference_wrapper<PersistentKeySignature const>>
{
    auto matches = std::vector<std::reference_wrapper<PersistentKeySignature const>>{};
    for (auto const position : positions_in_group(store.key_signature_target_key_index, store.key_signatures,
                                                  composite_key({target_user_id, target_key_id}),
                                                  key_signature_target_key_of, store.key_rows_examined))
    {
        matches.emplace_back(store.key_signatures[position]);
    }
    return matches;
}

namespace
{

    // The position of one backed-up session, through the (user, version, room, session) index while it is in step.
    [[nodiscard]] auto find_backup_session_position(PersistentStore const& store, std::string_view user_id,
                                                    std::string_view version, std::string_view room_id,
                                                    std::string_view session_id) -> std::optional<std::size_t>
    {
        auto const matches = [&](PersistentKeyBackupSession const& session) {
            return session.user_id == user_id && session.version == version && session.room_id == room_id &&
                   session.session_id == session_id;
        };
        if (store.key_backup_session_index.in_step(store.key_backup_sessions.size()))
        {
            store.key_backup_rows_examined.add(1U);
            auto const position =
                store.key_backup_session_index.find(composite_key({user_id, version, room_id, session_id}));
            if (!position.has_value())
            {
                return std::nullopt;
            }
            if (*position < store.key_backup_sessions.size() && matches(store.key_backup_sessions[*position]))
            {
                return position;
            }
        }
        store.key_backup_rows_examined.add(store.key_backup_sessions.size());
        for (auto position = std::size_t{0U}; position < store.key_backup_sessions.size(); ++position)
        {
            if (matches(store.key_backup_sessions[position]))
            {
                return position;
            }
        }
        return std::nullopt;
    }

    // The positions of a backup's sessions, optionally only those of one room.
    [[nodiscard]] auto backup_session_positions(PersistentStore const& store, std::string_view user_id,
                                                std::string_view version, std::optional<std::string_view> room_id)
        -> std::vector<std::size_t>
    {
        auto positions = positions_in_group(store.key_backup_version_session_index, store.key_backup_sessions,
                                            composite_key({user_id, version}), backup_session_group_of,
                                            store.key_backup_rows_examined);
        if (room_id.has_value())
        {
            std::erase_if(positions, [&](std::size_t position) {
                return store.key_backup_sessions[position].room_id != *room_id;
            });
        }
        return positions;
    }

    // Erases the session at `position` by moving the last session into its place, keeping both indexes in step.
    auto erase_backup_session_at(PersistentStore& store, std::size_t position) -> void
    {
        auto& rows = store.key_backup_sessions;
        digest_remove(ensure_backup_digest(store, rows[position].user_id, rows[position].version), rows[position]);
        auto const old_count = rows.size();
        auto const in_step = store.key_backup_session_index.in_step(old_count) &&
                             store.key_backup_version_session_index.in_step(old_count);
        auto const erased_key = in_step ? backup_session_key_of(rows[position]) : std::string{};
        auto const erased_group = in_step ? backup_session_group_of(rows[position]) : std::string{};
        auto const last_key = in_step ? backup_session_key_of(rows.back()) : std::string{};
        auto const last_group = in_step ? backup_session_group_of(rows.back()) : std::string{};
        if (position + 1U != old_count)
        {
            rows[position] = std::move(rows.back());
        }
        rows.pop_back();
        if (in_step)
        {
            store.key_backup_session_index.erase_swap(position, erased_key, last_key, old_count);
            store.key_backup_version_session_index.erase_swap(position, erased_group, last_group, old_count);
        }
        else
        {
            store.key_backup_session_index.rebuild(rows, backup_session_key_of);
            store.key_backup_version_session_index.rebuild(rows, backup_session_group_of);
        }
    }

    // Erases the sessions at `positions` (any order), highest first so a row moved into a gap is never one still
    // to be erased.
    auto erase_backup_sessions_at(PersistentStore& store, std::vector<std::size_t> positions) -> void
    {
        std::ranges::sort(positions, std::greater<>{});
        for (auto const position : positions)
        {
            erase_backup_session_at(store, position);
        }
    }

    // Replaces the JSON of the session at `position`, moving the version's digest from the old content to the new.
    auto replace_backup_session_json(PersistentStore& store, std::size_t position, std::string json) -> void
    {
        auto& row = store.key_backup_sessions[position];
        auto& digest = ensure_backup_digest(store, row.user_id, row.version);
        digest_remove(digest, row);
        row.json = std::move(json);
        digest_add(digest, row);
    }

    // Appends `session` and records it in both indexes.
    auto append_backup_session(PersistentStore& store, PersistentKeyBackupSession session) -> void
    {
        auto& digest = ensure_backup_digest(store, session.user_id, session.version);
        digest_add(digest, session);
        store.key_backup_sessions.push_back(std::move(session));
        auto const& added = store.key_backup_sessions.back();
        store.key_backup_session_index.note_appended(store.key_backup_sessions.size(), backup_session_key_of(added));
        store.key_backup_version_session_index.note_appended(store.key_backup_sessions.size(),
                                                             backup_session_group_of(added));
    }

    [[nodiscard]] auto backup_version_positions(PersistentStore const& store, std::string_view user_id)
        -> std::vector<std::size_t>
    {
        return positions_in_group(store.key_backup_user_version_index, store.key_backup_versions, std::string{user_id},
                                  backup_version_group_of, store.key_backup_rows_examined);
    }

} // namespace

auto find_key_backup_version(PersistentStore const& store, std::string_view user_id, std::string_view version)
    -> PersistentKeyBackupVersion const*
{
    for (auto const position : backup_version_positions(store, user_id))
    {
        if (store.key_backup_versions[position].version == version)
        {
            return &store.key_backup_versions[position];
        }
    }
    return nullptr;
}

auto latest_key_backup_version(PersistentStore const& store, std::string_view user_id)
    -> PersistentKeyBackupVersion const*
{
    auto const positions = backup_version_positions(store, user_id);
    return positions.empty() ? nullptr : &store.key_backup_versions[positions.back()];
}

auto count_key_backup_versions(PersistentStore const& store, std::string_view user_id) -> std::size_t
{
    return backup_version_positions(store, user_id).size();
}

auto count_key_backup_sessions(PersistentStore const& store, std::string_view user_id, std::string_view version)
    -> std::size_t
{
    auto const group = composite_key({user_id, version});
    if (store.key_backup_version_session_index.in_step(store.key_backup_sessions.size()))
    {
        store.key_backup_rows_examined.add(1U);
        return store.key_backup_version_session_index.count(group);
    }
    return backup_session_positions(store, user_id, version, std::nullopt).size();
}

auto count_user_key_backup_sessions(PersistentStore const& store, std::string_view user_id) -> std::size_t
{
    auto total = std::size_t{0U};
    for (auto const position : backup_version_positions(store, user_id))
    {
        total += count_key_backup_sessions(store, user_id, store.key_backup_versions[position].version);
    }
    return total;
}

auto user_key_backup_bytes(PersistentStore const& store, std::string_view user_id) -> std::uint64_t
{
    auto total = std::uint64_t{0U};
    for (auto const position : backup_version_positions(store, user_id))
    {
        total += read_backup_digest(store, user_id, store.key_backup_versions[position].version).bytes;
    }
    return total;
}

auto find_key_backup_session(PersistentStore const& store, std::string_view user_id, std::string_view version,
                             std::string_view room_id, std::string_view session_id) -> PersistentKeyBackupSession const*
{
    auto const position = find_backup_session_position(store, user_id, version, room_id, session_id);
    return position.has_value() ? &store.key_backup_sessions[*position] : nullptr;
}

auto key_backup_content_digest(PersistentStore const& store, std::string_view user_id, std::string_view version)
    -> std::string
{
    auto const digest = read_backup_digest(store, user_id, version);
    auto bytes = std::string(sizeof(digest.count) + sizeof(digest.sum), '\0');
    std::memcpy(bytes.data(), &digest.count, sizeof(digest.count));
    std::memcpy(bytes.data() + sizeof(digest.count), digest.sum.data(), sizeof(digest.sum));
    return bytes;
}

auto for_each_key_backup_session(PersistentStore const& store, std::string_view user_id, std::string_view version,
                                 std::function<void(PersistentKeyBackupSession const&)> const& visit) -> void
{
    for (auto const position : backup_session_positions(store, user_id, version, std::nullopt))
    {
        visit(store.key_backup_sessions[position]);
    }
}

[[nodiscard]] auto store_key_backup_version(PersistentStore& store, PersistentKeyBackupVersion version) -> bool
{
    if (!key_payload_is_valid(version.json) || version.version.empty())
    {
        return false;
    }
    if (!record_and_persist(
            store,
            record_statement(
                "upsert_key_backup_version",
                "INSERT INTO key_backup_versions VALUES ($1, $2, $3) ON CONFLICT (user_id, version) DO UPDATE SET json "
                "= $3",
                {public_value(version.user_id), public_value(version.version), sensitive_value(version.json)})))
    {
        return false;
    }
    sync_key_backup_version_index(store);
    for (auto const position : backup_version_positions(store, version.user_id))
    {
        if (store.key_backup_versions[position].version == version.version)
        {
            store.key_backup_versions[position].json = std::move(version.json);
            return true;
        }
    }
    store.key_backup_versions.push_back(std::move(version));
    store.key_backup_user_version_index.note_appended(store.key_backup_versions.size(),
                                                      store.key_backup_versions.back().user_id);
    return true;
}

[[nodiscard]] auto create_key_backup_version(PersistentStore& store, std::string_view user_id, std::string json)
    -> std::optional<std::string>
{
    if (user_id.empty() || !key_payload_is_valid(json))
    {
        return std::nullopt;
    }
    // One past the highest number ever issued to the user, so a deleted version's number is never issued again
    // and cannot inherit what was uploaded under it (F-60, ADR-0384). The versions still held are checked too:
    // the HTTP routes only create versions here, but store_key_backup_version can still write a row with any
    // number (a restored or edited database, a direct caller), and a number must not be issued twice for it.
    auto highest = std::uint64_t{0U};
    if (auto const issued = store.key_backup_version_high_water.find(std::string{user_id});
        issued != store.key_backup_version_high_water.end())
    {
        highest = issued->second;
    }
    sync_key_backup_version_index(store);
    for (auto const position : backup_version_positions(store, user_id))
    {
        auto const& held = store.key_backup_versions[position];
        auto number = std::uint64_t{0U};
        auto const* const end = held.version.data() + held.version.size();
        if (auto const parsed = std::from_chars(held.version.data(), end, number);
            parsed.ec == std::errc{} && parsed.ptr == end)
        {
            highest = std::max(highest, number);
        }
    }
    if (highest == std::numeric_limits<std::uint64_t>::max())
    {
        return std::nullopt;
    }
    auto const next = std::to_string(highest + 1U);
    auto const statements = std::vector<PreparedStatement>{
        record_statement("upsert_key_backup_version_counter",
                         "INSERT INTO key_backup_version_counters (user_id, last_version) VALUES ($1, $2) ON CONFLICT "
                         "(user_id) DO UPDATE SET last_version = $2",
                         {public_value(user_id), public_value(next)}),
        record_statement("insert_key_backup_version", "INSERT INTO key_backup_versions VALUES ($1, $2, $3)",
                         {public_value(user_id), public_value(next), sensitive_value(json)})};
    if (!commit_persistent_transaction(store, statements))
    {
        return std::nullopt;
    }
    store.key_backup_version_high_water[std::string{user_id}] = highest + 1U;
    store.key_backup_versions.push_back({std::string{user_id}, next, std::move(json)});
    store.key_backup_user_version_index.note_appended(store.key_backup_versions.size(),
                                                      store.key_backup_versions.back().user_id);
    return next;
}

[[nodiscard]] auto delete_key_backup_version(PersistentStore& store, std::string_view user_id, std::string_view version)
    -> bool
{
    sync_key_backup_version_index(store);
    auto version_position = std::optional<std::size_t>{};
    for (auto const position : backup_version_positions(store, user_id))
    {
        if (store.key_backup_versions[position].version == version)
        {
            version_position = position;
            break;
        }
    }
    if (!version_position.has_value())
    {
        return true; // Already absent — treat as idempotent success.
    }
    // The spec deletes "all key data related to the backup" with the backup: the sessions go in the same
    // transaction as the version row (the table's ON DELETE CASCADE is the second line of defence), and the
    // in-memory mirror follows only once both are durable (F-60).
    auto const statements = std::vector<PreparedStatement>{
        record_statement("delete_key_backup_version_sessions",
                         "DELETE FROM key_backup_sessions WHERE user_id = $1 AND version = $2",
                         {public_value(user_id), public_value(version)}),
        record_statement("delete_key_backup_version",
                         "DELETE FROM key_backup_versions WHERE user_id = $1 AND version = $2",
                         {public_value(user_id), public_value(version)})};
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    sync_key_backup_session_indexes(store);
    erase_backup_sessions_at(store, backup_session_positions(store, user_id, version, std::nullopt));
    store.key_backup_digests.erase(backup_digest_key(user_id, version));
    // Versions keep their order (the current one is the user's last), so this erase shifts and the version index,
    // which holds at most the versions, is rebuilt.
    store.key_backup_versions.erase(store.key_backup_versions.begin() + static_cast<std::ptrdiff_t>(*version_position));
    store.key_backup_user_version_index.rebuild(store.key_backup_versions, backup_version_group_of);
    return true;
}

[[nodiscard]] auto store_key_backup_session(PersistentStore& store, PersistentKeyBackupSession session) -> bool
{
    if (!key_payload_is_valid(session.json) || session.version.empty() || session.room_id.empty() ||
        session.session_id.empty())
    {
        return false;
    }
    if (!record_and_persist(
            store,
            record_statement(
                "upsert_key_backup_session",
                "INSERT INTO key_backup_sessions VALUES ($1, $2, $3, $4, $5) ON CONFLICT (user_id, version, room_id, "
                "session_id) DO UPDATE SET json = $5",
                {public_value(session.user_id), public_value(session.version), public_value(session.room_id),
                 public_value(session.session_id), sensitive_value(session.json)})))
    {
        return false;
    }
    sync_key_backup_session_indexes(store);
    if (auto const existing =
            find_backup_session_position(store, session.user_id, session.version, session.room_id, session.session_id);
        existing.has_value())
    {
        replace_backup_session_json(store, *existing, std::move(session.json));
        return true;
    }
    append_backup_session(store, std::move(session));
    return true;
}

[[nodiscard]] auto store_key_backup_sessions(PersistentStore& store, std::vector<PersistentKeyBackupSession> sessions)
    -> bool
{
    auto statements = std::vector<PreparedStatement>{};
    statements.reserve(sessions.size());
    for (auto const& session : sessions)
    {
        if (!key_payload_is_valid(session.json) || session.version.empty() || session.room_id.empty() ||
            session.session_id.empty())
        {
            return false;
        }
        statements.push_back(record_statement(
            "upsert_key_backup_session",
            "INSERT INTO key_backup_sessions VALUES ($1, $2, $3, $4, $5) ON CONFLICT (user_id, version, room_id, "
            "session_id) DO UPDATE SET json = $5",
            {public_value(session.user_id), public_value(session.version), public_value(session.room_id),
             public_value(session.session_id), sensitive_value(session.json)}));
    }
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    sync_key_backup_session_indexes(store);
    // One lookup and one append or replace per session: a batch costs its own size (ADR-0606).
    for (auto& session : sessions)
    {
        if (auto const existing = find_backup_session_position(store, session.user_id, session.version, session.room_id,
                                                               session.session_id);
            existing.has_value())
        {
            replace_backup_session_json(store, *existing, std::move(session.json));
        }
        else
        {
            append_backup_session(store, std::move(session));
        }
    }
    return true;
}

[[nodiscard]] auto delete_key_backup_room_sessions(PersistentStore& store, std::string_view user_id,
                                                   std::string_view version, std::string_view room_id) -> bool
{
    sync_key_backup_session_indexes(store);
    auto const positions = backup_session_positions(store, user_id, version, room_id);
    if (positions.empty())
    {
        return true;
    }
    if (!record_and_persist(store,
                            record_statement("delete_key_backup_room_sessions",
                                             "DELETE FROM key_backup_sessions WHERE user_id = $1 AND version = "
                                             "$2 AND room_id = $3",
                                             {public_value(user_id), public_value(version), public_value(room_id)})))
    {
        return false;
    }
    erase_backup_sessions_at(store, positions);
    return true;
}

[[nodiscard]] auto delete_key_backup_session(PersistentStore& store, std::string_view user_id, std::string_view version,
                                             std::string_view room_id, std::string_view session_id) -> bool
{
    sync_key_backup_session_indexes(store);
    auto const existing = find_backup_session_position(store, user_id, version, room_id, session_id);
    if (!existing.has_value())
    {
        return true;
    }
    if (!record_and_persist(store,
                            record_statement("delete_key_backup_session",
                                             "DELETE FROM key_backup_sessions WHERE user_id = $1 AND version = $2 AND "
                                             "room_id = $3 AND session_id = $4",
                                             {public_value(user_id), public_value(version), public_value(room_id),
                                              public_value(session_id)})))
    {
        return false;
    }
    erase_backup_session_at(store, *existing);
    return true;
}

[[nodiscard]] auto delete_all_key_backup_sessions(PersistentStore& store, std::string_view user_id,
                                                  std::string_view version) -> bool
{
    if (version.empty())
    {
        return false;
    }
    if (!record_and_persist(store,
                            record_statement("delete_all_key_backup_sessions",
                                             "DELETE FROM key_backup_sessions WHERE user_id = $1 AND version = $2",
                                             {public_value(user_id), public_value(version)})))
    {
        return false;
    }
    sync_key_backup_session_indexes(store);
    erase_backup_sessions_at(store, backup_session_positions(store, user_id, version, std::nullopt));
    return true;
}

namespace
{

    [[nodiscard]] auto insert_local_media_statement(PersistentLocalMedia const& media) -> PreparedStatement
    {
        return record_statement("insert_media",
                                "INSERT INTO media (media_id, owner_user_id, content_type, size_bytes, "
                                "hash_algorithm, digest, quarantined, removed, legacy_endpoint_visible, "
                                "upload_name) "
                                "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
                                {
                                    {media.media_id,                                   false},
                                    {media.owner_user_id,                              false},
                                    {media.content_type,                               false},
                                    {std::to_string(media.size_bytes),                 false},
                                    {media.hash_algorithm,                             false},
                                    {media.digest,                                     false},
                                    {media.quarantined ? "true" : "false",             false},
                                    {media.removed ? "true" : "false",                 false},
                                    {media.legacy_endpoint_visible ? "true" : "false", false},
                                    {media.upload_name,                                false}
        });
    }

    [[nodiscard]] auto delete_pending_media_upload_statement(std::string_view media_id) -> PreparedStatement
    {
        return record_statement("delete_pending_media_upload", "DELETE FROM media_pending_uploads WHERE media_id = $1",
                                {
                                    {std::string{media_id}, false}
        });
    }

    // One DELETE for a run of reservations (F-16): `media_id IN ($1, ..., $n)`. The text carries only parameter
    // numbers; the IDs are bound. A prepared statement takes at most 128 parameters, so a batch of 256 is two of
    // these, in the one transaction, never one statement per row.
    constexpr auto delete_ids_per_statement = std::size_t{128U};

    [[nodiscard]] auto delete_pending_media_uploads_statement(std::span<std::string const> media_ids)
        -> PreparedStatement
    {
        auto sql = std::string{"DELETE FROM media_pending_uploads WHERE media_id IN ("};
        auto parameters = std::vector<BoundValue>{};
        parameters.reserve(media_ids.size());
        for (auto const& media_id : media_ids)
        {
            sql += parameters.empty() ? "$" : ", $";
            sql += std::to_string(parameters.size() + 1U);
            parameters.push_back({media_id, false});
        }
        sql += ")";
        return record_statement("delete_pending_media_uploads", std::move(sql), std::move(parameters));
    }

    [[nodiscard]] auto insert_pending_media_upload_statement(PersistentPendingMediaUpload const& row)
        -> PreparedStatement
    {
        return record_statement("insert_pending_media_upload",
                                "INSERT INTO media_pending_uploads (media_id, owner_user_id, created_at_ms, "
                                "expires_at_ms) VALUES ($1, $2, $3, $4)",
                                {
                                    {row.media_id,                      false},
                                    {row.owner_user_id,                 false},
                                    {std::to_string(row.created_at_ms), false},
                                    {std::to_string(row.expires_at_ms), false}
        });
    }

    [[nodiscard]] auto upsert_media_blob_statement(PersistentMediaBlob const& blob) -> PreparedStatement
    {
        return record_statement("upsert_media_blob",
                                "INSERT INTO media_blobs VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT "
                                "(storage_id) DO "
                                "UPDATE SET hash_algorithm = $2, digest = $3, size_bytes = $4, bytes = "
                                "$5, ref_count = $6",
                                {
                                    {blob.storage_id, false},
                                    {blob.hash_algorithm, false},
                                    {blob.digest, false},
                                    {std::to_string(blob.size_bytes), false},
                                    // Raw binary payload (BLOB column): marked `binary` so
                                    // PostgreSQL binds it byte-exactly, and `sensitive` so
                                    // the content never reaches a query trace or log.
                                    {blob.bytes, true, true},
                                    {std::to_string(blob.ref_count), false}
        });
    }

    [[nodiscard]] auto remote_media_key(std::string_view server_name, std::string_view media_id) -> std::string
    {
        auto key = std::string{server_name};
        key += '\0';
        key += media_id;
        return key;
    }

    // Rebuilds each media index that is out of step with its vector. Costs the rows once; the commits call it first so
    // the lookups after it are by key (ADR-0633).
    auto ensure_media_indexes(PersistentStore& store) -> void
    {
        if (!store.local_media_index.in_step(store.local_media.size()))
        {
            store.media_rows_examined.add(store.local_media.size());
            store.local_media_index.rebuild(store.local_media, [](PersistentLocalMedia const& row) {
                return row.media_id;
            });
        }
        if (!store.remote_media_index.in_step(store.remote_media.size()))
        {
            store.media_rows_examined.add(store.remote_media.size());
            store.remote_media_index.rebuild(store.remote_media, [](PersistentRemoteMedia const& row) {
                return remote_media_key(row.server_name, row.media_id);
            });
        }
        if (!store.media_blob_index.in_step(store.media_blobs.size()))
        {
            store.media_rows_examined.add(store.media_blobs.size());
            store.media_blob_index.rebuild(store.media_blobs, [](PersistentMediaBlob const& row) {
                return row.storage_id;
            });
        }
    }

    // The position of the row `key` names in `rows`, by the index while it is in step and by a scan otherwise.
    template <typename Row, typename KeyOf>
    [[nodiscard]] auto find_media_row(PersistentStore const& store, std::vector<Row> const& rows,
                                      RowKeyIndex const& index, std::string const& key, KeyOf key_of)
        -> std::optional<std::size_t>
    {
        if (index.in_step(rows.size()))
        {
            auto const position = index.find(key);
            if (position.has_value() && *position < rows.size() && key_of(rows[*position]) == key)
            {
                return position;
            }
            return std::nullopt;
        }
        store.media_rows_examined.add(rows.size());
        for (auto position = std::size_t{0U}; position < rows.size(); ++position)
        {
            if (key_of(rows[position]) == key)
            {
                return position;
            }
        }
        return std::nullopt;
    }

    // Erases the row at `position` by moving the last row into its place, and keeps the index in step.
    template <typename Row, typename KeyOf>
    auto erase_media_row(std::vector<Row>& rows, RowKeyIndex& index, std::size_t position, KeyOf key_of) -> void
    {
        auto const old_count = rows.size();
        auto const erased_key = key_of(rows[position]);
        auto const moved_key = key_of(rows.back());
        if (position + 1U != old_count)
        {
            rows[position] = std::move(rows.back());
        }
        rows.pop_back();
        index.erase_swap(position, erased_key, moved_key, old_count);
    }

    auto local_media_key(PersistentLocalMedia const& row) -> std::string
    {
        return row.media_id;
    }

    auto media_blob_key(PersistentMediaBlob const& row) -> std::string
    {
        return row.storage_id;
    }

    auto remote_media_row_key(PersistentRemoteMedia const& row) -> std::string
    {
        return remote_media_key(row.server_name, row.media_id);
    }

    [[nodiscard]] auto local_media_row_is_valid(PersistentStore const& store, PersistentLocalMedia const& media) -> bool
    {
        if (!media_hash_is_valid(media.hash_algorithm, media.digest) || media.size_bytes == 0U)
        {
            return false;
        }
        return !find_media_row(store, store.local_media, store.local_media_index, media.media_id, local_media_key)
                    .has_value();
    }

    [[nodiscard]] auto media_blob_row_is_valid(PersistentMediaBlob const& blob) noexcept -> bool
    {
        return !blob.storage_id.empty() && !blob.hash_algorithm.empty() && !blob.digest.empty();
    }

    // ADR-0119: once a blob row is durable the store mirrors only its
    // metadata; its bytes are read from the database on demand. The memory
    // backend is the exception, because its mirror is the database: there the
    // bytes are kept when written and left alone when only the reference count
    // changes.
    auto remember_media_blob(PersistentStore& store, PersistentMediaBlob const& blob, bool bytes_written) -> void
    {
        auto const keep_bytes = store.backend == PersistentStoreBackend::memory && bytes_written;
        ensure_media_indexes(store);
        auto const position =
            find_media_row(store, store.media_blobs, store.media_blob_index, blob.storage_id, media_blob_key);
        if (!position.has_value())
        {
            store.media_blobs.push_back({blob.storage_id, blob.hash_algorithm, blob.digest, blob.size_bytes,
                                         keep_bytes ? blob.bytes : std::string{}, blob.ref_count});
            store.media_blob_index.note_appended(store.media_blobs.size(), blob.storage_id);
            return;
        }
        auto& existing = store.media_blobs[*position];
        existing.hash_algorithm = blob.hash_algorithm;
        existing.digest = blob.digest;
        existing.size_bytes = blob.size_bytes;
        existing.ref_count = blob.ref_count;
        if (bytes_written)
        {
            existing.bytes = keep_bytes ? blob.bytes : std::string{};
        }
    }

    [[nodiscard]] auto upsert_remote_media_statement(PersistentRemoteMedia const& media) -> PreparedStatement
    {
        return record_statement(
            "upsert_remote_media",
            "INSERT INTO remote_media (server_name, media_id, content_type, size_bytes, quarantined, "
            "local_media_id, fetched_at_ms) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (server_name, media_id) "
            "DO UPDATE SET content_type = $3, size_bytes = $4, quarantined = $5, local_media_id = $6, "
            "fetched_at_ms = $7",
            {
                {media.server_name,                    false},
                {media.media_id,                       false},
                {media.content_type,                   false},
                {std::to_string(media.size_bytes),     false},
                {media.quarantined ? "true" : "false", false},
                {media.local_media_id,                 false},
                {std::to_string(media.fetched_at_ms),  false}
        });
    }

    // ADR-0636: a blob row goes with its last reference, in the transaction that releases it.
    [[nodiscard]] auto delete_media_blob_statement(std::string_view storage_id) -> PreparedStatement
    {
        return record_statement("delete_media_blob", "DELETE FROM media_blobs WHERE storage_id = $1",
                                {
                                    {std::string{storage_id}, false}
        });
    }

    [[nodiscard]] auto update_media_blob_ref_count_statement(PersistentMediaBlob const& blob) -> PreparedStatement
    {
        return record_statement("update_media_blob_ref_count",
                                "UPDATE media_blobs SET ref_count = $2 WHERE storage_id = $1",
                                {
                                    {blob.storage_id,                false},
                                    {std::to_string(blob.ref_count), false}
        });
    }

} // namespace

[[nodiscard]] auto store_local_media(PersistentStore& store, PersistentLocalMedia media) -> bool
{
    ensure_media_indexes(store);
    if (!local_media_row_is_valid(store, media) || !record_and_persist(store, insert_local_media_statement(media)))
    {
        return false;
    }
    auto key = media.media_id;
    store.local_media.push_back(std::move(media));
    store.local_media_index.note_appended(store.local_media.size(), std::move(key));
    return true;
}

[[nodiscard]] auto commit_local_media_upload(PersistentStore& store, PersistentLocalMedia media,
                                             PersistentMediaBlob const& blob, bool new_blob,
                                             std::string_view completes_pending_media_id) -> bool
{
    ensure_media_indexes(store);
    if (!local_media_row_is_valid(store, media) || !media_blob_row_is_valid(blob) || blob.ref_count == 0U ||
        (new_blob && blob.bytes.size() != blob.size_bytes))
    {
        return false;
    }
    // DB-5: the record and the blob it points at are durable together or not at
    // all. A record without its blob would survive a restart as unservable
    // media, and a blob without its record as an orphaned reference count.
    // ADR-0119: a deduplicated upload's bytes are already durable, so only its
    // reference count is written; re-binding them would copy the whole file.
    auto const blob_statement =
        new_blob ? upsert_media_blob_statement(blob) : update_media_blob_ref_count_statement(blob);
    auto statements = std::vector<PreparedStatement>{insert_local_media_statement(media), blob_statement};
    // ADR-0212: content for a reserved mxc:// URI replaces the reservation in
    // the same transaction, so a restart never sees both or neither.
    if (!completes_pending_media_id.empty())
    {
        statements.push_back(delete_pending_media_upload_statement(completes_pending_media_id));
    }
    if (!commit_persistent_transaction(store, std::move(statements)))
    {
        return false;
    }
    auto media_key = media.media_id;
    store.local_media.push_back(std::move(media));
    store.local_media_index.note_appended(store.local_media.size(), std::move(media_key));
    remember_media_blob(store, blob, new_blob);
    if (!completes_pending_media_id.empty())
    {
        std::erase_if(store.pending_media_uploads,
                      [completes_pending_media_id](PersistentPendingMediaUpload const& row) {
                          return row.media_id == completes_pending_media_id;
                      });
    }
    return true;
}

[[nodiscard]] auto commit_pending_media_upload(PersistentStore& store, PersistentPendingMediaUpload row,
                                               std::vector<std::string> const& expired_media_ids) -> bool
{
    if (row.media_id.empty() || row.owner_user_id.empty() || row.expires_at_ms <= row.created_at_ms ||
        expired_media_ids.size() > max_pending_media_deleted_per_commit)
    {
        return false;
    }
    store.pending_media_rows_examined.add(store.pending_media_uploads.size());
    if (std::ranges::any_of(store.pending_media_uploads,
                            [&row](PersistentPendingMediaUpload const& existing) {
                                return existing.media_id == row.media_id;
                            }) ||
        std::ranges::any_of(store.local_media, [&row](PersistentLocalMedia const& existing) {
            return existing.media_id == row.media_id;
        }))
    {
        return false;
    }
    auto statements = std::vector<PreparedStatement>{};
    statements.reserve((expired_media_ids.size() / delete_ids_per_statement) + 2U);
    for (auto first = std::size_t{0U}; first < expired_media_ids.size(); first += delete_ids_per_statement)
    {
        auto const count = std::min(delete_ids_per_statement, expired_media_ids.size() - first);
        statements.push_back(delete_pending_media_uploads_statement(
            std::span<std::string const>{expired_media_ids}.subspan(first, count)));
    }
    statements.push_back(insert_pending_media_upload_statement(row));
    if (!commit_persistent_transaction(store, std::move(statements)))
    {
        return false;
    }
    // Hash-set membership: one probe per row held, not one scan of the expired list per row (F-16).
    auto const expired = std::unordered_set<std::string_view>{expired_media_ids.begin(), expired_media_ids.end()};
    store.pending_media_rows_examined.add(store.pending_media_uploads.size());
    std::erase_if(store.pending_media_uploads, [&expired](PersistentPendingMediaUpload const& existing) {
        return expired.contains(existing.media_id);
    });
    store.pending_media_uploads.push_back(std::move(row));
    return true;
}

auto prepare_media_blob_read(PersistentStore const& store, std::string_view storage_id) -> MediaBlobRead
{
    auto read = MediaBlobRead{};
    read.backend = store.backend;
    read.storage_id = std::string{storage_id};
    read.sqlite_path = store.sqlite_path;
    read.postgresql_conninfo = store.postgresql_conninfo;
    read.postgresql_runtime_role = store.postgresql_runtime_role;
    if (store.backend == PersistentStoreBackend::memory)
    {
        auto const position =
            find_media_row(store, store.media_blobs, store.media_blob_index, std::string{storage_id}, media_blob_key);
        if (position.has_value() && store.media_blobs[*position].ref_count > 0U)
        {
            read.memory_bytes = store.media_blobs[*position].bytes;
        }
    }
    return read;
}

auto read_media_blob(MediaBlobRead const& read) -> std::optional<std::string>
{
    switch (read.backend)
    {
    case PersistentStoreBackend::memory:
        return read.memory_bytes;
    case PersistentStoreBackend::sqlite:
        return detail::read_media_blob_from_sqlite(read.sqlite_path, read.storage_id);
    case PersistentStoreBackend::postgresql:
        return detail::read_media_blob_from_postgresql(read.postgresql_conninfo, read.postgresql_runtime_role,
                                                       read.storage_id);
    }
    return std::nullopt;
}

auto read_media_blob_chunk(MediaBlobRead const& read, std::uint64_t expected_size, std::uint64_t offset,
                           std::size_t length) -> std::optional<std::string>
{
    switch (read.backend)
    {
    case PersistentStoreBackend::memory:
        if (!read.memory_bytes.has_value() || read.memory_bytes->size() != expected_size || length == 0U ||
            offset > expected_size || length > expected_size - offset)
        {
            return std::nullopt;
        }
        return read.memory_bytes->substr(static_cast<std::size_t>(offset), length);
    case PersistentStoreBackend::sqlite:
        return detail::read_media_blob_chunk_from_sqlite(read.sqlite_path, read.storage_id, expected_size, offset,
                                                         length);
    case PersistentStoreBackend::postgresql:
        return detail::read_media_blob_chunk_from_postgresql(read.postgresql_conninfo, read.postgresql_runtime_role,
                                                             read.storage_id, expected_size, offset, length);
    }
    return std::nullopt;
}

[[nodiscard]] auto update_local_media_state(PersistentStore& store, std::string_view media_id, bool quarantined,
                                            bool removed) -> bool
{
    ensure_media_indexes(store);
    auto const existing_position =
        find_media_row(store, store.local_media, store.local_media_index, std::string{media_id}, local_media_key);
    if (!existing_position.has_value())
    {
        return false;
    }
    auto const existing = store.local_media.begin() + static_cast<std::ptrdiff_t>(*existing_position);
    if (!record_and_persist(store,
                            record_statement("update_media_state",
                                             "UPDATE media SET quarantined = $2, removed = $3 WHERE media_id = $1",
                                             {
                                                 {std::string{media_id},          false},
                                                 {quarantined ? "true" : "false", false},
                                                 {removed ? "true" : "false",     false}
    })))
    {
        return false;
    }
    existing->quarantined = quarantined;
    existing->removed = removed;
    return true;
}

namespace
{

    [[nodiscard]] auto policy_rule_upsert_statement(PersistentPolicyRule const& rule) -> PreparedStatement
    {
        return record_statement("upsert_policy_rule",
                                "INSERT INTO policy_rules VALUES ($1, $2, $3, $4, $5) ON CONFLICT (rule_id) DO UPDATE "
                                "SET scope = $2, entity = $3, action = $4, reason = $5",
                                {
                                    {rule.rule_id, false},
                                    {rule.scope,   false},
                                    {rule.entity,  false},
                                    {rule.action,  false},
                                    {rule.reason,  false}
        });
    }

    [[nodiscard]] auto policy_rule_delete_statement(std::string_view rule_id) -> PreparedStatement
    {
        return record_statement("delete_policy_rule", "DELETE FROM policy_rules WHERE rule_id = $1",
                                {public_value(rule_id)});
    }

    auto mirror_policy_rule(PersistentStore& store, PersistentPolicyRule rule) -> void
    {
        auto const existing = std::ranges::find_if(store.policy_rules, [&rule](PersistentPolicyRule const& current) {
            return current.rule_id == rule.rule_id;
        });
        if (existing != store.policy_rules.end())
        {
            *existing = std::move(rule);
            return;
        }
        store.policy_rules.push_back(std::move(rule));
    }

} // namespace

[[nodiscard]] auto commit_local_media_moderation(PersistentStore& store, std::string_view media_id, bool quarantined,
                                                 bool removed, PersistentAdminAction action, PersistentAuditEvent audit,
                                                 std::optional<PersistentPolicyRule> remote_rule) -> bool
{
    ensure_media_indexes(store);
    auto const media_position =
        find_media_row(store, store.local_media, store.local_media_index, std::string{media_id}, local_media_key);
    if (!media_position.has_value())
    {
        return false;
    }
    auto const media = store.local_media.begin() + static_cast<std::ptrdiff_t>(*media_position);
    if (media->removed || (removed && quarantined) || action.target != media_id)
    {
        return false;
    }
    auto blob = store.media_blobs.end();
    if (removed)
    {
        // The row of the file the record holds: its storage ID is derived from the digest and size, as
        // media::make_local_media_storage_id does. The storage ID is the primary key, so the match is unique.
        auto const storage_id = "blob_" + media->digest + "_" + std::to_string(media->size_bytes);
        auto const blob_position =
            find_media_row(store, store.media_blobs, store.media_blob_index, storage_id, media_blob_key);
        if (!blob_position.has_value())
        {
            return false;
        }
        blob = store.media_blobs.begin() + static_cast<std::ptrdiff_t>(*blob_position);
        if (blob->hash_algorithm != media->hash_algorithm || blob->digest != media->digest ||
            blob->size_bytes != media->size_bytes || blob->ref_count == 0U)
        {
            return false;
        }
    }
    audit.actor = observability::bounded_utf8(audit.actor, observability::max_audit_field_bytes);
    audit.target = observability::bounded_utf8(audit.target, observability::max_audit_field_bytes);
    audit.reason = observability::bounded_utf8(audit.reason, observability::max_audit_field_bytes);
    auto statements = std::vector<PreparedStatement>{
        record_statement("moderate_media_state", "UPDATE media SET quarantined = $2, removed = $3 WHERE media_id = $1",
                         {public_value(media_id), public_value(quarantined ? "true" : "false"),
                          public_value(removed ? "true" : "false")})};
    if (removed)
    {
        // Do not re-bind the payload. A shared blob keeps its bytes; the final reference deletes the row, and
        // with it the bytes, in the same transaction as removal metadata (ADR-0636).
        if (blob->ref_count == 1U)
        {
            statements.push_back(delete_media_blob_statement(blob->storage_id));
        }
        else
        {
            statements.push_back(
                record_statement("moderate_media_blob", "UPDATE media_blobs SET ref_count = $2 WHERE storage_id = $1",
                                 {public_value(blob->storage_id), public_value(std::to_string(blob->ref_count - 1U))}));
        }
    }
    statements.push_back(record_statement(
        "moderate_media_admin_action", "INSERT INTO admin_actions VALUES ($1, $2, $3)",
        {public_value(action.admin_user_id), public_value(action.action), public_value(action.target)}));
    statements.push_back(record_statement(
        "moderate_media_audit",
        "INSERT INTO audit_log (category, event_type, actor, target, reason, created_at_ms) VALUES "
        "($1, $2, $3, $4, $5, $6)",
        {public_value(audit.category), public_value(audit.event_type), public_value(audit.actor),
         public_value(audit.target), public_value(audit.reason), public_value(std::to_string(current_epoch_ms()))}));
    auto const blocks = quarantined || removed;
    // Recorded as an administrator's deletion of the rule, which is what keeps the next start from making the rule
    // again from another copy of the file that is still quarantined (ADR-0974).
    auto release = std::optional<PersistentAdminAction>{};
    if (remote_rule.has_value())
    {
        statements.push_back(blocks ? policy_rule_upsert_statement(*remote_rule)
                                    : policy_rule_delete_statement(remote_rule->rule_id));
        if (!blocks)
        {
            release =
                PersistentAdminAction{action.admin_user_id, "trust_safety.policy_rule.delete", remote_rule->rule_id};
            statements.push_back(record_statement(
                "moderate_media_release", "INSERT INTO admin_actions VALUES ($1, $2, $3)",
                {public_value(release->admin_user_id), public_value(release->action), public_value(release->target)}));
        }
    }
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    media->quarantined = quarantined;
    media->removed = removed;
    if (removed)
    {
        if (blob->ref_count == 1U)
        {
            erase_media_row(store.media_blobs, store.media_blob_index,
                            static_cast<std::size_t>(blob - store.media_blobs.begin()), media_blob_key);
        }
        else
        {
            --blob->ref_count;
        }
    }
    if (remote_rule.has_value())
    {
        if (blocks)
        {
            mirror_policy_rule(store, std::move(*remote_rule));
        }
        else
        {
            std::erase_if(store.policy_rules, [&remote_rule](PersistentPolicyRule const& rule) {
                return rule.rule_id == remote_rule->rule_id;
            });
        }
    }
    store.admin_actions.push_back(std::move(action));
    if (release.has_value())
    {
        store.admin_actions.push_back(std::move(*release));
    }
    remember_audit_event(store, std::move(audit));
    return true;
}

[[nodiscard]] auto store_remote_media(PersistentStore& store, PersistentRemoteMedia media) -> bool
{
    ensure_media_indexes(store);
    if (find_media_row(store, store.remote_media, store.remote_media_index,
                       remote_media_key(media.server_name, media.media_id), remote_media_row_key)
            .has_value())
    {
        return false;
    }
    // Insert-only, as before migration 020; the columns are named so the
    // statement survives columns being added.
    if (!record_and_persist(
            store, record_statement("insert_remote_media",
                                    "INSERT INTO remote_media (server_name, media_id, content_type, size_bytes, "
                                    "quarantined, local_media_id, fetched_at_ms) VALUES ($1, $2, $3, $4, $5, $6, $7)",
                                    {
                                        {media.server_name,                    false},
                                        {media.media_id,                       false},
                                        {media.content_type,                   false},
                                        {std::to_string(media.size_bytes),     false},
                                        {media.quarantined ? "true" : "false", false},
                                        {media.local_media_id,                 false},
                                        {std::to_string(media.fetched_at_ms),  false}
    })))
    {
        return false;
    }
    auto key = remote_media_key(media.server_name, media.media_id);
    store.remote_media.push_back(std::move(media));
    store.remote_media_index.note_appended(store.remote_media.size(), std::move(key));
    return true;
}

[[nodiscard]] auto commit_remote_media_admission(PersistentStore& store, PersistentLocalMedia media,
                                                 PersistentMediaBlob const& blob, bool new_blob,
                                                 PersistentRemoteMedia mapping,
                                                 std::vector<PersistentRemoteMediaRelease> const& releases,
                                                 std::vector<PersistentBlobReferenceCount> const& released_blobs)
    -> bool
{
    ensure_media_indexes(store);
    if (!local_media_row_is_valid(store, media) || !media_blob_row_is_valid(blob) || blob.ref_count == 0U ||
        (new_blob && blob.bytes.size() != blob.size_bytes) || mapping.server_name.empty() || mapping.media_id.empty() ||
        mapping.local_media_id != media.media_id)
    {
        return false;
    }
    // Releases first: a release of this same (server_name, media_id) deletes the
    // old cache row, which the upsert at the end then replaces.
    auto statements = std::vector<PreparedStatement>{};
    for (auto const& release : releases)
    {
        statements.push_back(record_statement("delete_released_remote_local_media",
                                              "DELETE FROM media WHERE media_id = $1",
                                              {
                                                  {release.local_media_id, false}
        }));
        statements.push_back(record_statement("delete_released_remote_media",
                                              "DELETE FROM remote_media WHERE server_name = $1 AND media_id = $2",
                                              {
                                                  {release.server_name, false},
                                                  {release.media_id,    false}
        }));
    }
    for (auto const& released : released_blobs)
    {
        // ADR-0636: the last reference deletes the row, and its bytes with it.
        if (released.ref_count == 0U)
        {
            statements.push_back(delete_media_blob_statement(released.storage_id));
            continue;
        }
        statements.push_back(
            record_statement("release_remote_media_blob", "UPDATE media_blobs SET ref_count = $2 WHERE storage_id = $1",
                             {
                                 {released.storage_id,                false},
                                 {std::to_string(released.ref_count), false}
        }));
    }
    statements.push_back(insert_local_media_statement(media));
    statements.push_back(new_blob ? upsert_media_blob_statement(blob) : update_media_blob_ref_count_statement(blob));
    statements.push_back(upsert_remote_media_statement(mapping));
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }

    for (auto const& release : releases)
    {
        if (auto const position = find_media_row(store, store.local_media, store.local_media_index,
                                                 release.local_media_id, local_media_key);
            position.has_value())
        {
            erase_media_row(store.local_media, store.local_media_index, *position, local_media_key);
        }
        if (auto const position =
                find_media_row(store, store.remote_media, store.remote_media_index,
                               remote_media_key(release.server_name, release.media_id), remote_media_row_key);
            position.has_value())
        {
            erase_media_row(store.remote_media, store.remote_media_index, *position, remote_media_row_key);
        }
    }
    for (auto const& released : released_blobs)
    {
        auto const position =
            find_media_row(store, store.media_blobs, store.media_blob_index, released.storage_id, media_blob_key);
        if (!position.has_value())
        {
            continue;
        }
        if (released.ref_count == 0U)
        {
            erase_media_row(store.media_blobs, store.media_blob_index, *position, media_blob_key);
        }
        else
        {
            store.media_blobs[*position].ref_count = released.ref_count;
        }
    }
    auto media_key = media.media_id;
    store.local_media.push_back(std::move(media));
    store.local_media_index.note_appended(store.local_media.size(), std::move(media_key));
    remember_media_blob(store, blob, new_blob);
    if (auto const position =
            find_media_row(store, store.remote_media, store.remote_media_index,
                           remote_media_key(mapping.server_name, mapping.media_id), remote_media_row_key);
        position.has_value())
    {
        erase_media_row(store.remote_media, store.remote_media_index, *position, remote_media_row_key);
    }
    auto mapping_key = remote_media_key(mapping.server_name, mapping.media_id);
    store.remote_media.push_back(std::move(mapping));
    store.remote_media_index.note_appended(store.remote_media.size(), std::move(mapping_key));
    return true;
}

[[nodiscard]] auto store_media_blob(PersistentStore& store, PersistentMediaBlob const& blob) -> bool
{
    if (!media_blob_row_is_valid(blob) || !record_and_persist(store, upsert_media_blob_statement(blob)))
    {
        return false;
    }
    remember_media_blob(store, blob, true);
    return true;
}

[[nodiscard]] auto append_audit_event(PersistentStore& store, PersistentAuditEvent event) -> bool
{
    // AUTH-1: actor, target and reason can carry client-supplied text. Bound them
    // here, at the lowest audit-append layer, so no caller can store more than
    // `max_audit_field_bytes` of it or leave it as malformed UTF-8. Idempotent,
    // so a caller that already bounded its values is unaffected.
    event.actor = observability::bounded_utf8(event.actor, observability::max_audit_field_bytes);
    event.target = observability::bounded_utf8(event.target, observability::max_audit_field_bytes);
    event.reason = observability::bounded_utf8(event.reason, observability::max_audit_field_bytes);
    if (event.created_at_ms == 0U)
    {
        event.created_at_ms = current_epoch_ms();
    }
    if (!record_and_persist(store,
                            record_statement("append_audit",
                                             "INSERT INTO audit_log (category, event_type, actor, target, reason, "
                                             "created_at_ms) VALUES ($1, $2, $3, $4, $5, $6)",
                                             {
                                                 {event.category,                      false},
                                                 {event.event_type,                    false},
                                                 {event.actor,                         false},
                                                 {event.target,                        false},
                                                 {event.reason,                        false},
                                                 {std::to_string(event.created_at_ms), false}
    })))
    {
        return false;
    }
    remember_audit_event(store, std::move(event));
    return true;
}

auto remember_audit_event(PersistentStore& store, PersistentAuditEvent event) -> void
{
    store.audit_log.push_back(std::move(event));
    while (store.audit_log.size() > max_in_memory_audit_events)
    {
        store.audit_log.pop_front();
        ++store.audit_log_evicted;
    }
}

[[nodiscard]] auto audit_rows_older_than_exist(PersistentStore const& store, std::uint64_t cutoff_ms)
    -> std::optional<bool>
{
    if (store.backend == PersistentStoreBackend::postgresql)
    {
        return detail::audit_rows_older_than_exist_in_postgresql(store.postgresql_conninfo,
                                                                 store.postgresql_runtime_role, cutoff_ms);
    }
    if (store.backend == PersistentStoreBackend::sqlite)
    {
        return detail::audit_rows_older_than_exist_in_sqlite(store.sqlite_path, cutoff_ms);
    }
    // No database: the window is all there is.
    return std::ranges::any_of(store.audit_log, [cutoff_ms](PersistentAuditEvent const& event) {
        return event.created_at_ms != 0U && event.created_at_ms < cutoff_ms;
    });
}

[[nodiscard]] auto delete_audit_rows_older_than(PersistentStore& store, std::uint64_t cutoff_ms, std::size_t limit)
    -> bool
{
    if (limit == 0U)
    {
        return true;
    }
    // The batch is chosen inside the statement, so a delete never holds more than `limit` rows. `limit` is a
    // size_t, so writing its digits into the text carries nothing a client chose. SQLite names rows by rowid and
    // PostgreSQL by ctid: audit_log has no key of its own (ADR-0489).
    auto const postgresql = store.backend == PersistentStoreBackend::postgresql;
    auto const row_name = std::string{postgresql ? "ctid" : "rowid"};
    auto const integer = std::string{postgresql ? "BIGINT" : "INTEGER"};
    auto const stamp = "CAST(created_at_ms AS " + integer + ")";
    return record_and_persist(store, record_statement("delete_expired_audit_rows",
                                                      "DELETE FROM audit_log WHERE " + row_name + " IN (SELECT " +
                                                          row_name + " FROM audit_log WHERE " + stamp + " > 0 AND " +
                                                          stamp + " < CAST($1 AS " + integer + ") LIMIT " +
                                                          std::to_string(limit) + ")",
                                                      {public_value(std::to_string(cutoff_ms))}));
}

auto forget_audit_events_older_than(PersistentStore& store, std::uint64_t cutoff_ms) -> std::size_t
{
    // The window is oldest first, so what is old is a prefix.
    auto removed = std::size_t{0U};
    while (!store.audit_log.empty() && store.audit_log.front().created_at_ms != 0U &&
           store.audit_log.front().created_at_ms < cutoff_ms)
    {
        store.audit_log.pop_front();
        ++removed;
    }
    return removed;
}

[[nodiscard]] auto collect_unusable_credentials(PersistentStore const& store, std::chrono::system_clock::time_point now,
                                                std::chrono::system_clock::duration expired_access_grace)
    -> UnusableCredentials
{
    auto unusable = UnusableCredentials{};
    for (auto const& token : store.access_tokens)
    {
        if (token.revoked || (token.expires_at.has_value() && *token.expires_at + expired_access_grace <= now))
        {
            unusable.access_token_hashes.push_back(token.token_hash);
        }
    }
    // One transient set of (user, device) keys per call, built when the first retired row asks (ADR-0590): a retired
    // refresh row of a device that no longer exists can never be presented usefully, and a login plus a logout on a
    // fresh device ID leaves one until it expires (for ever when the lifetime is 0). An unrevoked row is never
    // collected by this rule.
    auto live_devices = std::optional<std::unordered_set<std::string>>{};
    auto const device_key = [](std::string_view user_id, std::string_view device_id) {
        return std::to_string(user_id.size()) + ':' + std::string{user_id} + std::string{device_id};
    };
    auto const device_is_live = [&store, &live_devices, &device_key](PersistentRefreshToken const& token) {
        if (!live_devices.has_value())
        {
            live_devices.emplace();
            for (auto const& device : store.devices)
            {
                live_devices->insert(device_key(device.user_id, device.device_id));
            }
        }
        return live_devices->contains(device_key(token.user_id, token.device_id));
    };
    for (auto const& token : store.refresh_tokens)
    {
        if ((token.expires_at.has_value() && *token.expires_at <= now) || (token.revoked && !device_is_live(token)))
        {
            unusable.refresh_token_hashes.push_back(token.token_hash);
        }
    }
    return unusable;
}

[[nodiscard]] auto delete_credential_rows(PersistentStore& store, std::span<std::string const> access_token_hashes,
                                          std::span<std::string const> refresh_token_hashes) -> bool
{
    auto statements = std::vector<PreparedStatement>{};
    statements.reserve(access_token_hashes.size() + refresh_token_hashes.size());
    for (auto const& hash : access_token_hashes)
    {
        statements.push_back(record_statement("delete_unusable_access_token",
                                              "DELETE FROM access_tokens WHERE token_hash = $1",
                                              {
                                                  {hash, true}
        }));
    }
    for (auto const& hash : refresh_token_hashes)
    {
        statements.push_back(record_statement("delete_unusable_refresh_token",
                                              "DELETE FROM refresh_tokens WHERE token_hash = $1",
                                              {
                                                  {hash, true}
        }));
    }
    return commit_persistent_transaction(store, statements);
}

auto forget_credentials(PersistentStore& store, UnusableCredentials const& deleted) -> void
{
    // Housekeeping between two stored hashes of credentials that can no longer authenticate, not a check of a
    // presented token, so a hash set is fine here.
    auto const access =
        std::unordered_set<std::string>{deleted.access_token_hashes.begin(), deleted.access_token_hashes.end()};
    auto const refresh =
        std::unordered_set<std::string>{deleted.refresh_token_hashes.begin(), deleted.refresh_token_hashes.end()};
    std::ignore = store.access_tokens.erase_if([&access](PersistentAccessToken const& token) {
        return access.contains(token.token_hash);
    });
    std::ignore = store.refresh_tokens.erase_if([&refresh](PersistentRefreshToken const& token) {
        return refresh.contains(token.token_hash);
    });
}

[[nodiscard]] auto load_audit_events_by_type_prefix(PersistentStore const& store, std::string_view prefix,
                                                    std::size_t limit) -> std::vector<PersistentAuditEvent>
{
    store.audit_type_queries.add(1U);
    limit = std::min(limit, max_audit_query_rows);
    if (limit == 0U)
    {
        return {};
    }
    if (store.backend != PersistentStoreBackend::memory)
    {
        if (auto rows = detail::load_audit_events_from_backend(store, prefix, limit); rows.has_value())
        {
            return std::move(*rows);
        }
        log_diagnostic("audit.query_failed",
                       {
                           {"prefix", std::string{prefix}, false}
        },
                       observability::LogEventSeverity::warning);
    }
    // No database backend (or it could not be read): answer from the window.
    auto rows = std::vector<PersistentAuditEvent>{};
    for (auto event = store.audit_log.rbegin(); event != store.audit_log.rend() && rows.size() < limit; ++event)
    {
        if (event->event_type.starts_with(prefix))
        {
            rows.push_back(*event);
        }
    }
    return rows;
}

[[nodiscard]] auto append_admin_action(PersistentStore& store, PersistentAdminAction action) -> bool
{
    if (!record_and_persist(
            store,
            record_statement("append_admin_action", "INSERT INTO admin_actions VALUES ($1, $2, $3)",
                             {
                                 {action.admin_user_id, false},
                                 {action.action,        false},
                                 {action.target,        false}
    })))
    {
        return false;
    }
    store.admin_actions.push_back(std::move(action));
    return true;
}

namespace
{

    [[nodiscard]] auto admin_action_insert_statement(PersistentAdminAction const& action) -> PreparedStatement
    {
        return record_statement("append_admin_action", "INSERT INTO admin_actions VALUES ($1, $2, $3)",
                                {
                                    {action.admin_user_id, false},
                                    {action.action,        false},
                                    {action.target,        false}
        });
    }

} // namespace

[[nodiscard]] auto commit_policy_rule_with_audit(PersistentStore& store, PersistentPolicyRule rule,
                                                 PersistentAdminAction action, PersistentAuditEvent audit) -> bool
{
    if (rule.rule_id.empty() || rule.scope.empty() || rule.entity.empty() || rule.action.empty())
    {
        return false;
    }
    audit = stamped_audit_event(std::move(audit));
    auto const statements =
        std::vector<PreparedStatement>{policy_rule_upsert_statement(rule), admin_action_insert_statement(action),
                                       audit_insert_statement("policy_rule_audit", audit)};
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    mirror_policy_rule(store, std::move(rule));
    store.admin_actions.push_back(std::move(action));
    remember_audit_event(store, std::move(audit));
    return true;
}

[[nodiscard]] auto commit_policy_rule_removal_with_audit(PersistentStore& store, std::string_view rule_id,
                                                         PersistentAdminAction action, PersistentAuditEvent audit)
    -> bool
{
    if (rule_id.empty())
    {
        return false;
    }
    auto const existing = std::ranges::find_if(store.policy_rules, [rule_id](PersistentPolicyRule const& current) {
        return current.rule_id == rule_id;
    });
    if (existing == store.policy_rules.end())
    {
        return false;
    }
    audit = stamped_audit_event(std::move(audit));
    auto const statements =
        std::vector<PreparedStatement>{policy_rule_delete_statement(rule_id), admin_action_insert_statement(action),
                                       audit_insert_statement("policy_rule_audit", audit)};
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    store.policy_rules.erase(existing);
    store.admin_actions.push_back(std::move(action));
    remember_audit_event(store, std::move(audit));
    return true;
}

[[nodiscard]] auto store_policy_rule(PersistentStore& store, PersistentPolicyRule rule) -> bool
{
    if (rule.rule_id.empty() || rule.scope.empty() || rule.entity.empty() || rule.action.empty())
    {
        return false;
    }
    if (!record_and_persist(
            store,
            record_statement("upsert_policy_rule",
                             "INSERT INTO policy_rules VALUES ($1, $2, $3, $4, $5) ON CONFLICT (rule_id) DO UPDATE "
                             "SET scope = $2, entity = $3, action = $4, reason = $5",
                             {
                                 {rule.rule_id, false},
                                 {rule.scope,   false},
                                 {rule.entity,  false},
                                 {rule.action,  false},
                                 {rule.reason,  false}
    })))
    {
        return false;
    }
    auto existing = std::ranges::find_if(store.policy_rules, [&rule](PersistentPolicyRule const& current) {
        return current.rule_id == rule.rule_id;
    });
    if (existing != store.policy_rules.end())
    {
        *existing = std::move(rule);
        return true;
    }
    store.policy_rules.push_back(std::move(rule));
    return true;
}

[[nodiscard]] auto delete_policy_rule(PersistentStore& store, std::string_view rule_id) -> bool
{
    if (rule_id.empty())
    {
        return false;
    }
    auto const existing = std::ranges::find_if(store.policy_rules, [rule_id](PersistentPolicyRule const& current) {
        return current.rule_id == rule_id;
    });
    if (existing == store.policy_rules.end())
    {
        return false;
    }
    if (!record_and_persist(store, record_statement("delete_policy_rule", "DELETE FROM policy_rules WHERE rule_id = $1",
                                                    {public_value(rule_id)})))
    {
        return false;
    }
    store.policy_rules.erase(existing);
    return true;
}

namespace
{

    // Allocates the row's sync stream position and commits it. The in-memory mirror is left to
    // the caller, which already knows whether the row exists.
    [[nodiscard]] auto persist_account_data_row(PersistentStore& store, PersistentAccountData& data) -> bool
    {
        data.stream_id = allocate_sync_stream_id(store);
        // Per-room rows go to the dedicated `room_account_data` table whose
        // primary key includes room_id. Global rows continue to use the
        // legacy `account_data` table whose PK is (user_id, event_type).
        auto const statement =
            data.room_id.empty()
                ? record_statement(
                      "upsert_account_data",
                      "INSERT INTO account_data (user_id, event_type, json, stream_id) VALUES ($1, $2, $3, $4) "
                      "ON CONFLICT (user_id, event_type) DO UPDATE SET json = $3, stream_id = $4",
                      {public_value(data.user_id), public_value(data.event_type), sensitive_value(data.content_json),
                       public_value(std::to_string(data.stream_id))})
                : record_statement(
                      "upsert_room_account_data",
                      "INSERT INTO room_account_data (user_id, room_id, event_type, stream_id, json) VALUES ($1, "
                      "$2, $3, $4, $5) ON CONFLICT (user_id, room_id, event_type) DO UPDATE SET stream_id = $4, "
                      "json = $5",
                      {public_value(data.user_id), public_value(data.room_id), public_value(data.event_type),
                       public_value(std::to_string(data.stream_id)), sensitive_value(data.content_json)});
        return record_and_persist(store, statement);
    }

} // namespace

namespace
{

    auto const no_positions = std::vector<std::size_t>{};

    [[nodiscard]] auto account_data_index_in_step(PersistentStore const& store) noexcept -> bool
    {
        return store.account_data_indexed_rows == store.account_data.size();
    }

    // Brings the index in step with `account_data`; a writer calls this first, so that it can keep it so.
    auto ensure_account_data_index(PersistentStore& store) -> void
    {
        if (!account_data_index_in_step(store))
        {
            rebuild_account_data_index(store);
        }
    }

    // Every change of a row in memory, once the database has it: `data` replaces the row at `existing`, or is a new
    // one. The user's revision moves with a global row, so nothing goes on using what it parsed from the old one
    // (ADR-0979). Rows are never erased. Code that comes to erase some must rebuild the index, which moves every
    // revision.
    auto put_account_data_row(PersistentStore& store, std::optional<std::size_t> existing, PersistentAccountData data)
        -> void
    {
        if (data.room_id.empty())
        {
            store.account_data_revisions.written(data.user_id);
        }
        if (existing.has_value())
        {
            store.account_data[*existing] = std::move(data);
            return;
        }
        auto const position = store.account_data.size();
        store.account_data_user_index[data.user_id].push_back(position);
        store.account_data.push_back(std::move(data));
        store.account_data_indexed_rows = store.account_data.size();
    }

    // The positions of `user_id`'s rows from the index, or nullptr when the index cannot be trusted for this
    // user (out of step, or a position that no longer names one of the user's rows). An empty answer is real.
    [[nodiscard]] auto indexed_account_data_positions(PersistentStore const& store, std::string_view user_id)
        -> std::vector<std::size_t> const*
    {
        if (!account_data_index_in_step(store))
        {
            return nullptr;
        }
        auto const entry = store.account_data_user_index.find(std::string{user_id});
        if (entry == store.account_data_user_index.end())
        {
            return &no_positions;
        }
        auto const names_the_user = [&](std::size_t position) {
            return position < store.account_data.size() && store.account_data[position].user_id == user_id;
        };
        return std::ranges::all_of(entry->second, names_the_user) ? &entry->second : nullptr;
    }

    [[nodiscard]] auto find_account_data_position(PersistentStore const& store, std::string_view user_id,
                                                  std::string_view room_id, std::string_view event_type)
        -> std::optional<std::size_t>
    {
        auto const matches = [&](PersistentAccountData const& row) {
            return row.user_id == user_id && row.room_id == room_id && row.event_type == event_type;
        };
        if (auto const* positions = indexed_account_data_positions(store, user_id); positions != nullptr)
        {
            store.account_data_rows_examined.add(positions->size());
            for (auto const position : *positions)
            {
                if (matches(store.account_data[position]))
                {
                    return position;
                }
            }
            return std::nullopt;
        }
        store.account_data_rows_examined.add(store.account_data.size());
        for (auto position = std::size_t{0U}; position < store.account_data.size(); ++position)
        {
            if (matches(store.account_data[position]))
            {
                return position;
            }
        }
        return std::nullopt;
    }

} // namespace

auto rebuild_account_data_index(PersistentStore& store) -> void
{
    store.account_data_user_index.clear();
    for (auto position = std::size_t{0U}; position < store.account_data.size(); ++position)
    {
        store.account_data_user_index[store.account_data[position].user_id].push_back(position);
    }
    store.account_data_indexed_rows = store.account_data.size();
    store.account_data_revisions.loaded();
}

auto account_data_revision(PersistentStore const& store, std::string_view user_id)
    -> std::optional<AccountDataRevisions::Revision>
{
    return account_data_index_in_step(store) ? std::optional{store.account_data_revisions.of(user_id)} : std::nullopt;
}

auto for_each_user_account_data(PersistentStore const& store, std::string_view user_id,
                                std::function<void(PersistentAccountData const&)> const& visit) -> void
{
    if (auto const* positions = indexed_account_data_positions(store, user_id); positions != nullptr)
    {
        store.account_data_rows_examined.add(positions->size());
        for (auto const position : *positions)
        {
            visit(store.account_data[position]);
        }
        return;
    }
    store.account_data_rows_examined.add(store.account_data.size());
    for (auto const& row : store.account_data)
    {
        if (row.user_id == user_id)
        {
            visit(row);
        }
    }
}

[[nodiscard]] auto find_account_data_content(PersistentStore const& store, std::string_view user_id,
                                             std::string_view room_id, std::string_view event_type)
    -> std::optional<std::string>
{
    auto const position = find_account_data_position(store, user_id, room_id, event_type);
    if (!position.has_value())
    {
        return std::nullopt;
    }
    return store.account_data[*position].content_json;
}

auto account_data_row_bytes(PersistentAccountData const& row) noexcept -> std::uint64_t
{
    return canonicaljson::json_string_bytes(row.room_id) + canonicaljson::json_string_bytes(row.event_type) +
           row.content_json.size();
}

[[nodiscard]] auto store_account_data(PersistentStore& store, PersistentAccountData data) -> bool
{
    if (data.user_id.empty() || data.event_type.empty() || data.content_json.size() > max_account_data_row_bytes)
    {
        return false;
    }
    if (!persist_account_data_row(store, data))
    {
        return false;
    }
    ensure_account_data_index(store);
    auto const existing = find_account_data_position(store, data.user_id, data.room_id, data.event_type);
    put_account_data_row(store, existing, std::move(data));
    return true;
}

namespace
{

    // Stores `data` unless the user already holds `max_types` other types in the row's scope
    // (global when room_id is empty, otherwise that one room), or it grows the user's rows of every
    // scope past `max_user_bytes`. One pass over the user's in-memory rows counts the types, sums the
    // bytes and finds the row to update, because the PUT paths run under runtime.mutex. A refusal
    // writes nothing and allocates no sync stream position.
    [[nodiscard]] auto store_account_data_within_scope_cap(PersistentStore& store, PersistentAccountData data,
                                                           std::size_t max_types, std::uint64_t max_user_bytes)
        -> CappedAccountDataStore
    {
        if (data.content_json.size() > max_account_data_row_bytes)
        {
            return CappedAccountDataStore::too_large;
        }
        auto held_types = std::size_t{0U};
        auto other_rows_bytes = std::uint64_t{0U};
        auto existing = std::optional<std::size_t>{};
        ensure_account_data_index(store);
        if (auto const* positions = indexed_account_data_positions(store, data.user_id); positions != nullptr)
        {
            store.account_data_rows_examined.add(positions->size());
            for (auto const index : *positions)
            {
                auto const& row = store.account_data[index];
                auto const in_scope = row.room_id == data.room_id;
                held_types += in_scope ? 1U : 0U;
                if (in_scope && row.event_type == data.event_type)
                {
                    existing = index;
                    continue;
                }
                other_rows_bytes += account_data_row_bytes(row);
            }
        }
        if (!existing.has_value() && held_types >= max_types)
        {
            return CappedAccountDataStore::over_cap;
        }
        // Only growth is refused, so a user already above the limit can still make rows smaller.
        auto const new_bytes = account_data_row_bytes(data);
        auto const old_bytes =
            existing.has_value() ? account_data_row_bytes(store.account_data[*existing]) : std::uint64_t{0U};
        if (new_bytes > old_bytes && other_rows_bytes + new_bytes > max_user_bytes)
        {
            return CappedAccountDataStore::over_bytes;
        }
        if (!persist_account_data_row(store, data))
        {
            return CappedAccountDataStore::failed;
        }
        put_account_data_row(store, existing, std::move(data));
        return CappedAccountDataStore::stored;
    }

} // namespace

[[nodiscard]] auto store_global_account_data_within_cap(PersistentStore& store, PersistentAccountData data,
                                                        std::size_t max_global_types, std::uint64_t max_user_bytes)
    -> CappedAccountDataStore
{
    if (data.user_id.empty() || data.event_type.empty() || !data.room_id.empty())
    {
        return CappedAccountDataStore::failed;
    }
    return store_account_data_within_scope_cap(store, std::move(data), max_global_types, max_user_bytes);
}

[[nodiscard]] auto store_room_account_data_within_cap(PersistentStore& store, PersistentAccountData data,
                                                      std::size_t max_room_types, std::uint64_t max_user_bytes)
    -> CappedAccountDataStore
{
    if (data.user_id.empty() || data.event_type.empty() || data.room_id.empty())
    {
        return CappedAccountDataStore::failed;
    }
    return store_account_data_within_scope_cap(store, std::move(data), max_room_types, max_user_bytes);
}

[[nodiscard]] auto store_account_data_within_bytes(PersistentStore& store, PersistentAccountData data,
                                                   std::uint64_t max_user_bytes) -> CappedAccountDataStore
{
    if (data.user_id.empty() || data.event_type.empty())
    {
        return CappedAccountDataStore::failed;
    }
    return store_account_data_within_scope_cap(store, std::move(data), std::numeric_limits<std::size_t>::max(),
                                               max_user_bytes);
}

namespace
{

    [[nodiscard]] auto same_receipt_key(PersistentReceipt const& left, PersistentReceipt const& right) noexcept -> bool
    {
        return left.room_id == right.room_id && left.receipt_type == right.receipt_type &&
               left.user_id == right.user_id && left.thread_id == right.thread_id;
    }

    [[nodiscard]] auto find_receipt_position(PersistentStore const& store, PersistentReceipt const& key)
        -> std::optional<std::size_t>
    {
        if (store.receipt_key_index.in_step(store.receipts.size()))
        {
            store.receipt_rows_examined.add(1U);
            auto const position = store.receipt_key_index.find(receipt_key_of(key));
            if (!position.has_value())
            {
                return std::nullopt;
            }
            if (*position < store.receipts.size() && same_receipt_key(store.receipts[*position], key))
            {
                return position;
            }
        }
        return find_in_group(
            store.receipt_user_room_index, store.receipts, receipt_user_room_group_of(key), receipt_user_room_group_of,
            [&key](PersistentReceipt const& current) {
                return same_receipt_key(current, key);
            },
            store.receipt_rows_examined);
    }

    // Erases the row with `key`'s identity, if there is one. The indexes must be in step.
    auto erase_receipt_row(PersistentStore& store, PersistentReceipt const& key) -> void
    {
        if (auto const position = find_receipt_position(store, key); position.has_value())
        {
            erase_receipt_position(store, *position);
        }
    }

} // namespace

namespace
{

    [[nodiscard]] auto receipt_row_is_valid(PersistentReceipt const& receipt) noexcept -> bool
    {
        // Defence in depth (F-53): an event ID, and the thread root's event ID a receipt may be filed
        // under, are at most 255 bytes (Appendices, "Event IDs"). Callers check the shape; this keeps a
        // row from growing past what a receipt can mean, whichever path writes it.
        return !receipt.room_id.empty() && !receipt.receipt_type.empty() && !receipt.user_id.empty() &&
               !receipt.event_id.empty() && receipt.event_id.size() <= events::max_id_length_bytes &&
               receipt.thread_id.size() <= events::max_id_length_bytes;
    }

    [[nodiscard]] auto receipt_delete_statement(PersistentReceipt const& victim) -> PreparedStatement
    {
        return record_statement(
            "delete_receipt",
            "DELETE FROM receipts WHERE room_id = $1 AND receipt_type = $2 AND user_id = $3 AND thread_id = $4",
            {public_value(victim.room_id), public_value(victim.receipt_type), public_value(victim.user_id),
             public_value(victim.thread_id)});
    }

    // What a batch of receipts does to the rows that are held: which it replaces, which it adds and which go. It reads
    // a row only when the batch names it or evicts it, so its cost follows the batch and never the rows that the users
    // of the batch hold besides (ADR-0959). It changes nothing in the store; `apply` does, once the batch is committed.
    // The store's indexes must be in step from the first call to `apply`.
    class ReceiptBatchPlan final
    {
    public:
        explicit ReceiptBatchPlan(PersistentStore const& store)
            : m_store{store}
        {
        }

        // The held row with `key`'s identity goes, if there is one.
        auto remove(PersistentReceipt const& key) -> void
        {
            auto& group = group_of(key);
            if (auto const position = find_receipt_position(m_store, key);
                position.has_value() && m_removed.insert(*position).second && is_threaded_receipt(key))
            {
                --group.threaded;
            }
        }

        // `receipt` is stored, in the place of the held or planned one with its identity. Returns the user's own oldest
        // threaded row in the room when the receipt takes that one's place under the limit (ADR-0737).
        [[nodiscard]] auto put(PersistentReceipt const& receipt) -> std::optional<PersistentReceipt>
        {
            auto evicted = std::optional<PersistentReceipt>{};
            auto& group = group_of(receipt);
            auto const key = receipt_key_of(receipt);
            if (auto const named = m_planned_by_key.find(key); named != m_planned_by_key.end())
            {
                auto& planned = m_planned[named->second];
                group.added.erase({planned.row.stream_id, named->second});
                planned.row = receipt;
                note_threaded(group, receipt, named->second);
                return evicted;
            }
            auto position = find_receipt_position(m_store, receipt);
            if (position.has_value() && m_removed.contains(*position))
            {
                position.reset(); // the held one is gone already
            }
            if (position.has_value())
            {
                m_replaced.insert(*position);
            }
            else if (is_threaded_receipt(receipt))
            {
                if (group.threaded >= max_threaded_receipt_rows_per_user_room)
                {
                    evicted = evict_oldest_threaded(group);
                }
                ++group.threaded;
            }
            m_planned.push_back({receipt, position, false});
            m_planned_by_key.emplace(key, m_planned.size() - 1U);
            note_threaded(group, receipt, m_planned.size() - 1U);
            return evicted;
        }

        // Plans the removal of the oldest remote rows until at most `max_rows` are left, and returns them. No row that
        // the batch stores is taken, nor one of a local user: those are their unread state, and a peer must not be able
        // to erase them.
        [[nodiscard]] auto evict_remote_past(std::size_t max_rows) -> std::vector<PersistentReceipt>
        {
            auto victims = std::vector<PersistentReceipt>{};
            auto total = m_store.receipts.size() - m_removed.size();
            for (auto const& planned : m_planned)
            {
                total += !planned.dropped && !planned.position.has_value() ? 1U : 0U;
            }
            for (auto const& [stream_id, position] : m_store.receipt_order_index.remote())
            {
                if (total <= max_rows)
                {
                    break;
                }
                m_store.receipt_rows_examined.add(1U);
                if (m_replaced.contains(position) || !m_removed.insert(position).second)
                {
                    continue;
                }
                victims.push_back(m_store.receipts[position]);
                --total;
            }
            return victims;
        }

        // Makes the change in `store`, the one the plan was made for.
        auto apply(PersistentStore& store) && -> void
        {
            for (auto& planned : m_planned)
            {
                if (!planned.dropped && planned.position.has_value())
                {
                    replace_receipt_row(store, *planned.position, std::move(planned.row));
                }
            }
            // Highest first, so the row moved into a gap is never one still to be erased.
            for (auto const position : m_removed)
            {
                erase_receipt_position(store, position);
            }
            for (auto& planned : m_planned)
            {
                if (!planned.dropped && !planned.position.has_value())
                {
                    append_receipt_row(store, std::move(planned.row));
                }
            }
        }

    private:
        struct Planned final
        {
            PersistentReceipt row{};
            // The held row it replaces.
            std::optional<std::size_t> position{};
            // Evicted by a later receipt of the batch.
            bool dropped{false};
        };

        // One (room, user)'s threaded rows.
        struct Group final
        {
            // How many there are, as the plan leaves them.
            std::size_t threaded{0U};
            // The held ones, oldest first, from the first that was not looked at yet.
            ReceiptOrderIndex::Entries const* held{nullptr};
            ReceiptOrderIndex::Entries::const_iterator next{};
            // The planned ones: stream position, then place in m_planned.
            std::set<std::pair<std::uint64_t, std::size_t>> added{};
        };

        [[nodiscard]] auto group_of(PersistentReceipt const& receipt) -> Group&
        {
            auto const [entry, first] = m_groups.try_emplace(receipt_user_room_group_of(receipt));
            auto& group = entry->second;
            if (first)
            {
                group.held = &m_store.receipt_order_index.threaded(entry->first);
                group.next = group.held->begin();
                group.threaded = group.held->size();
            }
            return group;
        }

        static auto note_threaded(Group& group, PersistentReceipt const& receipt, std::size_t planned) -> void
        {
            if (is_threaded_receipt(receipt))
            {
                group.added.emplace(receipt.stream_id, planned);
            }
        }

        [[nodiscard]] auto evict_oldest_threaded(Group& group) -> std::optional<PersistentReceipt>
        {
            // A replaced row counts by its new place in the order, among the added ones.
            while (group.next != group.held->end() &&
                   (m_removed.contains(group.next->second) || m_replaced.contains(group.next->second)))
            {
                ++group.next;
            }
            auto const held_is_oldest = group.next != group.held->end() &&
                                        (group.added.empty() || group.next->first <= group.added.begin()->first);
            if (held_is_oldest)
            {
                auto const position = group.next->second;
                m_store.receipt_rows_examined.add(1U);
                m_removed.insert(position);
                --group.threaded;
                return m_store.receipts[position];
            }
            if (group.added.empty())
            {
                return std::nullopt;
            }
            auto& planned = m_planned[group.added.begin()->second];
            group.added.erase(group.added.begin());
            planned.dropped = true;
            m_planned_by_key.erase(receipt_key_of(planned.row));
            if (planned.position.has_value())
            {
                m_replaced.erase(*planned.position);
                m_removed.insert(*planned.position);
            }
            --group.threaded;
            return planned.row;
        }

        PersistentStore const& m_store;
        std::vector<Planned> m_planned{};
        std::unordered_map<std::string, std::size_t> m_planned_by_key{};
        std::unordered_map<std::string, Group> m_groups{};
        // Places of held rows.
        std::unordered_set<std::size_t> m_replaced{};
        std::set<std::size_t, std::greater<>> m_removed{};
    };

    // Commits `incoming` (and the deletion of `evicted`, and of the oldest remote rows when the table would pass
    // `max_rows`) as one transaction, then applies it to the mirror. The work is bounded by the batch and by what it
    // evicts, never by the table nor by what the users of the batch hold (ADR-0652, ADR-0959).
    [[nodiscard]] auto commit_receipts(PersistentStore& store, std::vector<PersistentReceipt> incoming,
                                       std::optional<PersistentReceipt> evicted, std::size_t max_rows) -> bool
    {
        if (!std::ranges::all_of(incoming, receipt_row_is_valid))
        {
            return false;
        }
        if (incoming.empty())
        {
            return true;
        }
        sync_receipt_indexes(store);
        auto plan = ReceiptBatchPlan{store};
        auto statements = std::vector<PreparedStatement>{};
        if (evicted.has_value())
        {
            plan.remove(*evicted);
            statements.push_back(receipt_delete_statement(*evicted));
        }
        // The batch takes its sync stream positions together and persists the counter once, inside its own
        // transaction, instead of one commit per position (ADR-0652). None is taken when the ceiling is too near.
        auto positions = SyncPositions{store};
        if (store.next_sync_stream_id + incoming.size() >=
            static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))
        {
            throw std::overflow_error{"the sync stream counter is at its ceiling"};
        }
        for (auto& receipt : incoming)
        {
            receipt.stream_id = positions.take();
            // A new threaded row past the limit takes the place of the user's own oldest threaded row in the room
            // (ADR-0737), so a user cannot grow the table by naming thread after thread.
            if (auto const oldest = plan.put(receipt); oldest.has_value())
            {
                statements.push_back(receipt_delete_statement(*oldest));
            }
            statements.push_back(record_statement(
                "upsert_receipt",
                "INSERT INTO receipts (room_id, receipt_type, user_id, thread_id, event_id, ts, stream_id) VALUES "
                "($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (room_id, receipt_type, user_id, thread_id) DO UPDATE SET "
                "event_id = $5, ts = $6, stream_id = $7",
                {public_value(receipt.room_id), public_value(receipt.receipt_type), public_value(receipt.user_id),
                 public_value(receipt.thread_id), public_value(receipt.event_id),
                 public_value(std::to_string(receipt.ts)), public_value(std::to_string(receipt.stream_id))}));
        }
        // Past `max_rows` the oldest remote rows go: read from the ordered index, so the cost is the number evicted,
        // not the table.
        if (max_rows != 0U)
        {
            for (auto const& victim : plan.evict_remote_past(max_rows))
            {
                statements.push_back(receipt_delete_statement(victim));
            }
        }
        if (!positions.commit(std::move(statements)))
        {
            return false;
        }
        std::move(plan).apply(store);
        return true;
    }

} // namespace

[[nodiscard]] auto store_receipt(PersistentStore& store, PersistentReceipt receipt,
                                 std::optional<PersistentReceipt> evicted) -> bool
{
    auto batch = std::vector<PersistentReceipt>{};
    batch.push_back(std::move(receipt));
    return commit_receipts(store, std::move(batch), std::move(evicted), 0U);
}

[[nodiscard]] auto store_receipts(PersistentStore& store, std::vector<PersistentReceipt> receipts, std::size_t max_rows)
    -> bool
{
    return commit_receipts(store, std::move(receipts), std::nullopt, max_rows);
}

[[nodiscard]] auto has_receipt(PersistentStore const& store, PersistentReceipt const& key) -> bool
{
    return find_receipt(store, key) != nullptr;
}

[[nodiscard]] auto find_receipt(PersistentStore const& store, PersistentReceipt const& key) -> PersistentReceipt const*
{
    auto const position = find_receipt_position(store, key);
    return position.has_value() ? &store.receipts[*position] : nullptr;
}

[[nodiscard]] auto remove_receipt(PersistentStore& store, PersistentReceipt const& receipt) -> bool
{
    sync_receipt_indexes(store);
    if (!find_receipt_position(store, receipt).has_value())
    {
        return false;
    }
    if (!record_and_persist(store, record_statement("delete_receipt",
                                                    "DELETE FROM receipts WHERE room_id = $1 AND receipt_type = $2 "
                                                    "AND user_id = $3 AND thread_id = $4",
                                                    {public_value(receipt.room_id), public_value(receipt.receipt_type),
                                                     public_value(receipt.user_id), public_value(receipt.thread_id)})))
    {
        return false;
    }
    erase_receipt_row(store, receipt);
    return true;
}

[[nodiscard]] auto receipts_in_room(PersistentStore const& store, std::string_view room_id)
    -> std::vector<PersistentReceipt const*>
{
    auto rows = std::vector<PersistentReceipt const*>{};
    for (auto const position : positions_in_group(store.receipt_room_index, store.receipts, std::string{room_id},
                                                  receipt_room_group_of, store.receipt_rows_examined))
    {
        rows.push_back(&store.receipts[position]);
    }
    return rows;
}

[[nodiscard]] auto receipts_of_user_in_room(PersistentStore const& store, std::string_view room_id,
                                            std::string_view user_id) -> std::vector<PersistentReceipt const*>
{
    auto rows = std::vector<PersistentReceipt const*>{};
    for (auto const position :
         positions_in_group(store.receipt_user_room_index, store.receipts, composite_key({room_id, user_id}),
                            receipt_user_room_group_of, store.receipt_rows_examined))
    {
        rows.push_back(&store.receipts[position]);
    }
    return rows;
}

namespace
{

    // The identity of one queued row: stream ids are allocated once, but the recipient is part of the key
    // because the table's primary key is (stream_id, target_user_id, target_device_id).
    struct ToDeviceRowKey final
    {
        std::uint64_t stream_id{0U};
        std::string target_user_id{};
        std::string target_device_id{};
    };

    struct RecipientQueue;

    // What one sender holds of a bounded set of queued rows (run-3 C12, ADR-0674): the row and byte counts, and the
    // rows by stream ID with the queue each is in, so the sender's oldest row is the first entry.
    struct SenderHold final
    {
        std::uint64_t rows{0U};
        std::uint64_t bytes{0U};
        std::map<std::uint64_t, RecipientQueue*> by_id{};
    };

    // The queued rows of one bounded set (a device's queue, or all of a user's queues) grouped by who sent them, with
    // the senders ranked by how much of the bound each holds (ADR-0674). A sender may hold at most half of the bound; a
    // full set gives way by evicting the oldest row of the sender holding the most, ties going to the sender with the
    // oldest row. Every operation is logarithmic in the number of senders. A sender is a local user ID or a remote
    // server (`to_device_share_of`).
    class ShareBook final
    {
    public:
        // `rows` and `bytes` are the bound's limits; zero means that dimension is not bounded.
        auto bound(std::uint64_t rows, std::uint64_t bytes) noexcept -> void
        {
            m_max_rows = rows;
            m_max_bytes = bytes;
        }

        auto add(std::string const& sender, std::uint64_t stream_id, std::uint64_t bytes, RecipientQueue* queue) -> void
        {
            auto& hold = m_holds[sender];
            if (hold.rows != 0U)
            {
                m_ranking.erase(key_of(sender, hold));
            }
            ++hold.rows;
            hold.bytes += bytes;
            hold.by_id.emplace(stream_id, queue);
            m_ranking.insert(key_of(sender, hold));
        }

        auto remove(std::string const& sender, std::uint64_t stream_id, std::uint64_t bytes) -> void
        {
            auto const found = m_holds.find(sender);
            if (found == m_holds.end())
            {
                return;
            }
            auto& hold = found->second;
            m_ranking.erase(key_of(sender, hold));
            hold.by_id.erase(stream_id);
            --hold.rows;
            hold.bytes -= bytes;
            if (hold.rows == 0U)
            {
                m_holds.erase(found);
                return;
            }
            m_ranking.insert(key_of(sender, hold));
        }

        // True when `sender` holds a row, another sender does too, and one more message of `bytes` would take `sender`
        // past half of the bound. A sender alone in the set has no one to leave room for, so it may use all of it; the
        // first message of another sender takes room back from the largest holder.
        [[nodiscard]] auto must_evict_own(std::string const& sender, std::uint64_t bytes) const -> bool
        {
            auto const found = m_holds.find(sender);
            if (found == m_holds.end() || m_holds.size() < 2U)
            {
                return false;
            }
            return (m_max_rows > 0U && found->second.rows + 1U > m_max_rows / 2U) ||
                   (m_max_bytes > 0U && found->second.bytes + bytes > m_max_bytes / 2U);
        }

        // The sender holding the most of the bound, or nullptr when nothing is queued.
        [[nodiscard]] auto largest() const -> std::string const*
        {
            return m_ranking.empty() ? nullptr : &std::get<3>(*m_ranking.rbegin());
        }

        // The sender's oldest row: its stream ID and queue.
        [[nodiscard]] auto oldest_of(std::string const& sender) const -> std::pair<std::uint64_t, RecipientQueue*>
        {
            auto const& first = *m_holds.at(sender).by_id.begin();
            return {first.first, first.second};
        }

    private:
        // (share in parts per million of the tighter limit, rows, the inverse of the oldest stream ID so that the
        // oldest row ranks higher, sender): the greatest key is the sender to take a row from.
        using Key = std::tuple<std::uint64_t, std::uint64_t, std::uint64_t, std::string>;

        [[nodiscard]] auto key_of(std::string const& sender, SenderHold const& hold) const -> Key
        {
            auto share = std::uint64_t{0U};
            if (m_max_rows > 0U)
            {
                share = std::max(share, hold.rows * 1'000'000U / m_max_rows);
            }
            if (m_max_bytes > 0U)
            {
                share = std::max(share, hold.bytes * 1'000'000U / m_max_bytes);
            }
            return {share, hold.rows, std::numeric_limits<std::uint64_t>::max() - hold.by_id.begin()->first, sender};
        }

        std::uint64_t m_max_rows{0U};
        std::uint64_t m_max_bytes{0U};
        std::map<std::string, SenderHold> m_holds{};
        std::set<Key> m_ranking{};
    };

    // One row of a recipient's queue as the byte and count bounds see it.
    struct QueuedRow final
    {
        std::uint64_t stream_id{0U};
        std::uint64_t created_at_ms{0U};
        std::uint64_t bytes{0U};
        // Who the row is charged to (run-3 C12, ADR-0674): a local sender's user ID, a remote sender's server.
        std::string sender{};
    };

    // A recipient's rows, oldest first, and their total bytes. Built from the rows once per batch, so the
    // total is right whatever happened to the rows before (eviction, acknowledgement, hydration).
    struct RecipientQueue final
    {
        std::string key{};
        std::string user_id{};
        std::string device_id{};
        std::deque<QueuedRow> rows{};
        std::uint64_t bytes{0U};
        // The queue's rows by sender, against the per-device bound.
        ShareBook book{};
    };

    // All of one user's queues together (ADR-0618): their row and byte totals and, against the per-user bound, their
    // rows by sender, so the oldest row of a sender across devices is found whichever device holds it.
    struct RecipientUser final
    {
        std::uint64_t rows{0U};
        std::uint64_t bytes{0U};
        ShareBook book{};
    };

    // The rows one atomic to-device write adds and evicts, and the statements
    // that do it. Building a batch changes nothing in `PersistentStore`; the
    // caller commits `statements` in one transaction and only then applies the
    // batch to the in-memory mirror.
    struct ToDeviceBatch final
    {
        std::vector<PreparedStatement> statements{};
        std::vector<PersistentToDeviceMessage> added{};
        std::vector<ToDeviceRowKey> evicted{};
        // The queue of every recipient the batch names, by `recipient_key`. Empty when the store applies no
        // bound, because nothing is then evicted.
        std::unordered_map<std::string, RecipientQueue> queues{};
        // Every user the batch names, with the rows of all their devices, not only the devices named.
        std::unordered_map<std::string, RecipientUser> users{};
    };

    // `out` is the key of a recipient; the user ID's length leads so no user ID can run into the device ID.
    auto assign_recipient_key(std::string& out, std::string_view user_id, std::string_view device_id) -> void
    {
        out.assign(std::to_string(user_id.size()));
        out.push_back(':');
        out.append(user_id);
        out.append(device_id);
    }

    [[nodiscard]] auto to_device_bounds_apply(PersistentStore const& store) noexcept -> bool
    {
        return store.to_device_message_ttl_seconds > 0U || store.max_to_device_messages_per_user_device > 0U ||
               store.max_to_device_bytes_per_user_device > 0U || store.max_to_device_messages_per_user > 0U ||
               store.max_to_device_bytes_per_user > 0U;
    }

    // What a sender's queued rows are charged to: a sender on this server is its own user ID, a sender on another
    // server is that server, which chooses its users' IDs and so cannot be split by them (run-3 C12, ADR-0674).
    [[nodiscard]] auto to_device_share_of(PersistentStore const& store, std::string_view sender_user_id) -> std::string
    {
        auto const colon = sender_user_id.find(':');
        if (colon == std::string_view::npos || sender_user_id.substr(colon + 1U) == store.local_server_name)
        {
            return std::string{sender_user_id};
        }
        return std::string{sender_user_id.substr(colon + 1U)};
    }

    [[nodiscard]] auto to_device_message_is_valid(PersistentStore const& store,
                                                  PersistentToDeviceMessage const& message) noexcept -> bool
    {
        if (message.sender_user_id.empty() || message.target_user_id.empty() || message.message_type.empty() ||
            message.content_json.empty())
        {
            return false;
        }
        // A message the recipient's queue could never hold is refused whole (F-14); the callers that take
        // content from a client or a remote server check it first, to answer precisely.
        return to_device_content_fits(store, message.content_json) &&
               (store.max_to_device_bytes_per_user_device == 0U ||
                message.content_json.size() <= store.max_to_device_bytes_per_user_device) &&
               (store.max_to_device_bytes_per_user == 0U ||
                message.content_json.size() <= store.max_to_device_bytes_per_user);
    }

    // Gathers the rows of every user `messages` names through the per-user index (ADR-0618): the work is those
    // users' own rows, each bounded by the per-user limits, and other users' rows are never read. All of a user's
    // queues are gathered, not only the devices named, because the per-user limits count them all.
    auto index_to_device_recipients(PersistentStore& store, std::vector<PersistentToDeviceMessage> const& messages,
                                    ToDeviceBatch& batch) -> void
    {
        if (!to_device_bounds_apply(store))
        {
            return;
        }
        sync_to_device_indexes(store);
        auto const queue_of = [&batch, &store](std::string_view user_id,
                                               std::string_view device_id) -> RecipientQueue& {
            auto key = std::string{};
            assign_recipient_key(key, user_id, device_id);
            auto& queue = batch.queues[key];
            if (queue.key.empty())
            {
                queue.key = std::move(key);
                queue.user_id = std::string{user_id};
                queue.device_id = std::string{device_id};
                queue.book.bound(store.max_to_device_messages_per_user_device,
                                 store.max_to_device_bytes_per_user_device);
            }
            return queue;
        };
        for (auto const& message : messages)
        {
            std::ignore = queue_of(message.target_user_id, message.target_device_id);
            auto const [user, first_seen] = batch.users.try_emplace(message.target_user_id);
            if (!first_seen)
            {
                continue;
            }
            user->second.book.bound(store.max_to_device_messages_per_user, store.max_to_device_bytes_per_user);
            for (auto const position :
                 positions_in_group(store.to_device_user_index, store.to_device_messages, message.target_user_id,
                                    to_device_user_group_of, store.to_device_rows_examined))
            {
                auto const& row = store.to_device_messages[position];
                auto const bytes = static_cast<std::uint64_t>(row.content_json.size());
                auto& queue = queue_of(row.target_user_id, row.target_device_id);
                auto const sender = to_device_share_of(store, row.sender_user_id);
                queue.rows.push_back({row.stream_id, row.created_at_ms, bytes, sender});
                queue.book.add(sender, row.stream_id, bytes, &queue);
                user->second.book.add(sender, row.stream_id, bytes, &queue);
                queue.bytes += bytes;
                ++user->second.rows;
                user->second.bytes += bytes;
            }
        }
        for (auto& [recipient, queue] : batch.queues)
        {
            std::ranges::sort(queue.rows, {}, &QueuedRow::stream_id);
        }
    }

    // Takes the row `stream_id` out of `queue` for `batch`: the DELETE statement, the eviction record, and every
    // total and share that counted it. The row is found by a binary search of the queue, which is in stream order.
    auto evict_queued_row(ToDeviceBatch& batch, RecipientUser& user, RecipientQueue& queue, std::uint64_t stream_id)
        -> void
    {
        auto const row = std::ranges::lower_bound(queue.rows, stream_id, {}, &QueuedRow::stream_id);
        batch.statements.push_back(
            record_statement("delete_to_device_message",
                             "DELETE FROM to_device_messages WHERE stream_id = $1 AND target_user_id = $2 AND "
                             "target_device_id = $3",
                             {public_value(std::to_string(row->stream_id)), public_value(queue.user_id),
                              public_value(queue.device_id)}));
        batch.evicted.push_back({row->stream_id, queue.user_id, queue.device_id});
        queue.bytes -= row->bytes;
        --user.rows;
        user.bytes -= row->bytes;
        queue.book.remove(row->sender, row->stream_id, row->bytes);
        user.book.remove(row->sender, row->stream_id, row->bytes);
        queue.rows.erase(row);
    }

    // Allocates the message's stream id, works out which rows the per-recipient
    // bounds evict to make room (CSAZ-10, F-14), and appends the DELETE and INSERT
    // statements to `batch`. Rows already added or evicted by `batch` count, so
    // two messages for one recipient in a single batch are bounded together.
    // Needs `index_to_device_recipients` to have run for the batch.
    // The stream id is consumed even if the batch is never committed: `positions` then records it on its own, so
    // that ids are only ever skipped, also across a restart.
    //
    // Run-3 C12 (ADR-0674): no sender can stop another sender's message from being queued. At each bound (the device's
    // queue, then the user's queues) a sender may hold at most half; a message from a sender at its share evicts that
    // sender's own oldest row, and a message that finds the bound full evicts the oldest row of the sender holding the
    // most, which is never the incoming sender's message itself. Nothing is dropped.
    auto prepare_to_device_enqueue(PersistentStore& store, SyncPositions& positions, PersistentToDeviceMessage message,
                                   ToDeviceBatch& batch) -> void
    {
        message.stream_id = positions.take();
        message.created_at_ms = current_epoch_ms();

        auto const ttl_ms = static_cast<std::uint64_t>(store.to_device_message_ttl_seconds) * 1000ULL;
        auto const now_ms = message.created_at_ms;
        auto const message_bytes = static_cast<std::uint64_t>(message.content_json.size());

        if (to_device_bounds_apply(store))
        {
            auto key = std::string{};
            assign_recipient_key(key, message.target_user_id, message.target_device_id);
            auto& queue = batch.queues[key];
            auto& user = batch.users[message.target_user_id];
            auto const sender = to_device_share_of(store, message.sender_user_id);
            // Rows come off the front in stream order, which is age order. created_at_ms == 0 is a row written before
            // migration 019: its age is unknown, so it is not expired here, as in the drain; the count and byte bounds
            // still apply to it.
            if (ttl_ms > 0U)
            {
                for (auto row = queue.rows.begin(); row != queue.rows.end();)
                {
                    if (row->created_at_ms == 0U)
                    {
                        ++row;
                        continue;
                    }
                    if (now_ms <= row->created_at_ms || now_ms - row->created_at_ms < ttl_ms)
                    {
                        break;
                    }
                    auto const stream_id = row->stream_id;
                    evict_queued_row(batch, user, queue, stream_id);
                    row = std::ranges::lower_bound(queue.rows, stream_id, {}, &QueuedRow::stream_id);
                }
            }
            auto const settle = [&](ShareBook& book, auto const& over_budget) {
                while (book.must_evict_own(sender, message_bytes))
                {
                    auto const [stream_id, from] = book.oldest_of(sender);
                    evict_queued_row(batch, user, *from, stream_id);
                }
                while (over_budget())
                {
                    auto const* const victim = book.largest();
                    if (victim == nullptr)
                    {
                        break;
                    }
                    auto const [stream_id, from] = book.oldest_of(*victim);
                    evict_queued_row(batch, user, *from, stream_id);
                }
            };
            settle(queue.book, [&] {
                return !queue.rows.empty() &&
                       ((store.max_to_device_messages_per_user_device > 0U &&
                         queue.rows.size() >= store.max_to_device_messages_per_user_device) ||
                        (store.max_to_device_bytes_per_user_device > 0U &&
                         queue.bytes + message_bytes > store.max_to_device_bytes_per_user_device));
            });
            // Then the user as a whole: whichever device holds a sender's oldest row loses it first (ADR-0618).
            settle(user.book, [&] {
                return (store.max_to_device_messages_per_user > 0U &&
                        user.rows >= store.max_to_device_messages_per_user) ||
                       (store.max_to_device_bytes_per_user > 0U &&
                        user.bytes + message_bytes > store.max_to_device_bytes_per_user);
            });
            queue.rows.push_back({message.stream_id, message.created_at_ms, message_bytes, sender});
            queue.bytes += message_bytes;
            ++user.rows;
            user.bytes += message_bytes;
            queue.book.add(sender, message.stream_id, message_bytes, &queue);
            user.book.add(sender, message.stream_id, message_bytes, &queue);
        }

        batch.statements.push_back(record_statement(
            "insert_to_device_message",
            "INSERT INTO to_device_messages (stream_id, sender_user_id, target_user_id, target_device_id, "
            "message_type, content, created_at_ms) VALUES ($1, $2, $3, $4, $5, $6, $7)",
            {public_value(std::to_string(message.stream_id)), public_value(message.sender_user_id),
             public_value(message.target_user_id), public_value(message.target_device_id),
             public_value(message.message_type), sensitive_value(message.content_json),
             public_value(std::to_string(message.created_at_ms))}));
        batch.added.push_back(std::move(message));
    }

    // Removes `victims` through the recipient index (ADR-0618): the work is the rows of the recipients named, with
    // each row's stream id looked up in a hash rather than compared with every victim.
    auto erase_to_device_rows(PersistentStore& store, std::vector<ToDeviceRowKey> const& victims) -> void
    {
        if (victims.empty())
        {
            return;
        }
        sync_to_device_indexes(store);
        auto by_recipient = std::unordered_map<std::string, std::unordered_set<std::uint64_t>>{};
        for (auto const& victim : victims)
        {
            by_recipient[composite_key({victim.target_user_id, victim.target_device_id})].insert(victim.stream_id);
        }
        auto positions = std::vector<std::size_t>{};
        positions.reserve(victims.size());
        for (auto const& [recipient, stream_ids] : by_recipient)
        {
            for (auto const position :
                 positions_in_group(store.to_device_recipient_index, store.to_device_messages, recipient,
                                    to_device_recipient_group_of, store.to_device_rows_examined))
            {
                if (stream_ids.contains(store.to_device_messages[position].stream_id))
                {
                    positions.push_back(position);
                }
            }
        }
        erase_to_device_positions(store, std::move(positions));
    }

    // Mirrors a committed batch into memory. Call only after the commit succeeded.
    auto apply_to_device_batch(PersistentStore& store, ToDeviceBatch&& batch) -> void
    {
        sync_to_device_indexes(store);
        for (auto& message : batch.added)
        {
            store.to_device_messages.push_back(std::move(message));
            auto const& added = store.to_device_messages.back();
            store.to_device_recipient_index.note_appended(store.to_device_messages.size(),
                                                          to_device_recipient_group_of(added));
            store.to_device_user_index.note_appended(store.to_device_messages.size(), to_device_user_group_of(added));
        }
        erase_to_device_rows(store, batch.evicted);
    }

    [[nodiscard]] auto insert_client_txn_statement(PersistentClientTxnRecord const& record) -> PreparedStatement
    {
        return record_statement(
            "insert_client_txn_id",
            "INSERT INTO client_txn_ids (user_id, room_id, event_type, txn_id, event_id, device_id, created_at_ms) "
            "VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
            {public_value(record.user_id), public_value(record.room_id), public_value(record.event_type),
             public_value(record.txn_id), public_value(record.event_id), public_value(record.device_id),
             public_value(std::to_string(record.created_at_ms))});
    }

    // The idempotency key of a record: each part length-prefixed, so no part can run into the next. The
    // device is part of it: a transaction ID is scoped to one device (F-52, ADR-0380).
    [[nodiscard]] auto client_txn_key(std::string_view user_id, std::string_view device_id, std::string_view room_id,
                                      std::string_view event_type, std::string_view txn_id) -> std::string
    {
        auto key = std::string{};
        for (auto const part : {user_id, device_id, room_id, event_type, txn_id})
        {
            key += std::to_string(part.size());
            key.push_back(':');
            key.append(part);
        }
        return key;
    }

    auto index_client_txn(PersistentStore& store, std::size_t position) -> void
    {
        auto const& record = store.client_txn_ids[position];
        store.client_txn_key_index.emplace(
            client_txn_key(record.user_id, record.device_id, record.room_id, record.event_type, record.txn_id),
            position);
        if (!record.event_id.empty())
        {
            store.client_txn_event_index.emplace(record.event_id, position);
        }
    }

    // Gives a record that carries no time the time it is made.
    auto stamp_client_txn(PersistentClientTxnRecord& record) -> void
    {
        if (record.created_at_ms == 0U)
        {
            record.created_at_ms = current_epoch_ms();
        }
    }

    // Adds a record to `client_txn_ids` and, while the indexes cover every earlier record, to them.
    auto append_client_txn(PersistentStore& store, PersistentClientTxnRecord record) -> void
    {
        auto const covered = store.client_txn_indexed_rows == store.client_txn_ids.size();
        store.client_txn_ids.push_back(std::move(record));
        if (covered)
        {
            index_client_txn(store, store.client_txn_ids.size() - 1U);
            ++store.client_txn_indexed_rows;
        }
    }

} // namespace

[[nodiscard]] auto enqueue_to_device_messages(PersistentStore& store, std::vector<PersistentToDeviceMessage> messages)
    -> bool
{
    if (!std::ranges::all_of(messages, [&store](PersistentToDeviceMessage const& message) {
            return to_device_message_is_valid(store, message);
        }))
    {
        return false;
    }
    if (messages.empty())
    {
        return true;
    }
    auto batch = ToDeviceBatch{};
    index_to_device_recipients(store, messages, batch);
    auto positions = SyncPositions{store};
    for (auto& message : messages)
    {
        prepare_to_device_enqueue(store, positions, std::move(message), batch);
    }
    if (!positions.commit(std::move(batch.statements)))
    {
        return false;
    }
    apply_to_device_batch(store, std::move(batch));
    return true;
}

[[nodiscard]] auto enqueue_to_device_message(PersistentStore& store, PersistentToDeviceMessage message) -> bool
{
    auto messages = std::vector<PersistentToDeviceMessage>{};
    messages.push_back(std::move(message));
    return enqueue_to_device_messages(store, std::move(messages));
}

[[nodiscard]] auto enqueue_to_device_messages_with_client_txn(PersistentStore& store,
                                                              std::vector<PersistentToDeviceMessage> messages,
                                                              PersistentClientTxnRecord record) -> bool
{
    if (record.user_id.empty() || record.event_type.empty() || record.txn_id.empty() ||
        !std::ranges::all_of(messages, [&store](PersistentToDeviceMessage const& message) {
            return to_device_message_is_valid(store, message);
        }))
    {
        return false;
    }
    // Already recorded (a concurrent retry that got in first): the request that
    // recorded it committed its messages in the same transaction, so there is
    // nothing left to deliver.
    if (find_client_txn_event_id(store, record.user_id, record.device_id, record.room_id, record.event_type,
                                 record.txn_id)
            .has_value())
    {
        return true;
    }
    stamp_client_txn(record);

    auto batch = ToDeviceBatch{};
    index_to_device_recipients(store, messages, batch);
    auto positions = SyncPositions{store};
    for (auto& message : messages)
    {
        prepare_to_device_enqueue(store, positions, std::move(message), batch);
    }
    batch.statements.push_back(insert_client_txn_statement(record));
    if (!positions.commit(std::move(batch.statements)))
    {
        return false;
    }
    apply_to_device_batch(store, std::move(batch));
    append_client_txn(store, std::move(record));
    return true;
}

[[nodiscard]] auto to_device_content_fits(PersistentStore const& store, std::string_view content_json) noexcept -> bool
{
    return store.max_to_device_message_bytes == 0U || content_json.size() <= store.max_to_device_message_bytes;
}

[[nodiscard]] auto to_device_queue_bytes(PersistentStore const& store, std::string_view user_id,
                                         std::string_view device_id) -> std::uint64_t
{
    auto bytes = std::uint64_t{0U};
    for (auto const position : positions_in_group(store.to_device_recipient_index, store.to_device_messages,
                                                  composite_key({user_id, device_id}), to_device_recipient_group_of,
                                                  store.to_device_rows_examined))
    {
        bytes += store.to_device_messages[position].content_json.size();
    }
    return bytes;
}

[[nodiscard]] auto has_to_device_message_after(PersistentStore const& store, std::string_view user_id,
                                               std::string_view device_id, std::uint64_t since_stream_id) -> bool
{
    return std::ranges::any_of(positions_in_group(store.to_device_recipient_index, store.to_device_messages,
                                                  composite_key({user_id, device_id}), to_device_recipient_group_of,
                                                  store.to_device_rows_examined),
                               [&](std::size_t position) {
                                   return store.to_device_messages[position].stream_id > since_stream_id;
                               });
}

[[nodiscard]] auto drain_to_device_messages(PersistentStore& store, std::string_view user_id,
                                            std::string_view device_id, std::uint64_t since_stream_id,
                                            std::uint64_t upper_stream_id) -> std::vector<PersistentToDeviceMessage>
{
    // The queues that address the requesting device. Empty target_device_id or "*" means broadcast to all of this
    // user's devices; otherwise a row is addressed to one specific device.
    sync_to_device_indexes(store);
    auto recipients = std::vector<std::string>{composite_key({user_id, device_id})};
    for (auto const broadcast : {std::string_view{}, std::string_view{"*"}})
    {
        if (broadcast != device_id)
        {
            recipients.push_back(composite_key({user_id, broadcast}));
        }
    }

    // Delete-on-acknowledgement, not delete-on-read. The upper bound is the
    // response snapshot: newer rows stay pending so next_batch cannot
    // acknowledge a room key that was never put in the /sync response.
    auto drained = std::vector<PersistentToDeviceMessage>{};
    auto to_purge = std::vector<ToDeviceRowKey>{};
    auto const ttl_ms = static_cast<std::uint64_t>(store.to_device_message_ttl_seconds) * 1000ULL;
    auto const now_ms = current_epoch_ms();
    for (auto const& recipient : recipients)
    {
        for (auto const position :
             positions_in_group(store.to_device_recipient_index, store.to_device_messages, recipient,
                                to_device_recipient_group_of, store.to_device_rows_examined))
        {
            auto const& message = store.to_device_messages[position];
            if (message.stream_id > upper_stream_id)
            {
                continue;
            }
            auto const expired = ttl_ms > 0U && message.created_at_ms > 0U && (now_ms > message.created_at_ms) &&
                                 (now_ms - message.created_at_ms >= ttl_ms);
            auto const acknowledged = message.stream_id <= since_stream_id;
            auto const targeted_device = !message.target_device_id.empty() && message.target_device_id != "*";
            if (expired || (acknowledged && targeted_device))
            {
                // Expired rows are removed regardless of device scope; acknowledged,
                // device-targeted rows are removed as normal. Broadcast rows are
                // shared across this user's devices and are not acknowledged
                // per-device here, so they persist until TTL or a new broadcast
                // replaces them under the per-recipient cap.
                to_purge.push_back({message.stream_id, message.target_user_id, message.target_device_id});
                continue;
            }
            if (!acknowledged)
            {
                drained.push_back(message);
            }
        }
    }
    // Callers page through the result and acknowledge up to the last row they
    // sent, so it is ascending in stream_id whatever order the store holds.
    std::ranges::stable_sort(drained, {}, &PersistentToDeviceMessage::stream_id);
    // CSAZ-10: purge TTL-expired and acknowledged rows together in one
    // transaction, so a failed durable delete leaves the in-memory mirror
    // unchanged rather than dropping rows the client has not yet acknowledged.
    if (!to_purge.empty())
    {
        auto statements = std::vector<PreparedStatement>{};
        statements.reserve(to_purge.size());
        for (auto const& message : to_purge)
        {
            statements.push_back(
                record_statement("delete_to_device_message",
                                 "DELETE FROM to_device_messages WHERE stream_id = $1 AND target_user_id = $2 AND "
                                 "target_device_id = $3",
                                 {public_value(std::to_string(message.stream_id)), public_value(message.target_user_id),
                                  public_value(message.target_device_id)}));
        }
        if (commit_persistent_transaction(store, statements))
        {
            erase_to_device_rows(store, to_purge);
        }
    }
    return drained;
}

[[nodiscard]] auto record_device_list_changes(PersistentStore& store, std::vector<PersistentDeviceListChange> changes)
    -> bool
{
    if (changes.empty())
    {
        return true;
    }
    for (auto const& change : changes)
    {
        if (change.observer_user_id.empty() || change.subject_user_id.empty())
        {
            return false;
        }
        if (change.change_type != "changed" && change.change_type != "left")
        {
            return false;
        }
    }
    // A pair named twice in one batch keeps its last entry, so the batch can
    // never insert the same (stream_id, observer, subject) key twice.
    {
        auto seen = std::set<std::pair<std::string, std::string>>{};
        auto kept = std::vector<PersistentDeviceListChange>{};
        kept.reserve(changes.size());
        for (auto index = changes.size(); index > 0U; --index)
        {
            auto& change = changes[index - 1U];
            if (seen.emplace(change.observer_user_id, change.subject_user_id).second)
            {
                kept.push_back(std::move(change));
            }
        }
        std::ranges::reverse(kept);
        changes = std::move(kept);
    }
    // The rows the batch replaces, found by pair: an observer may hold a row for every user of the federation, chosen
    // by the servers of those users, so neither the rows of the observer nor the table is read (ADR-0898).
    sync_device_list_indexes(store);
    auto stale_positions = std::vector<std::size_t>{};
    for (auto const& change : changes)
    {
        std::ranges::copy(positions_in_group(store.device_list_pair_index, store.device_list_changes,
                                             device_list_pair_group_of(change), device_list_pair_group_of,
                                             store.device_list_rows_examined),
                          std::back_inserter(stale_positions));
    }
    // One stream position for the whole batch: the primary key is
    // (stream_id, observer, subject), so rows for distinct pairs coexist.
    auto positions = SyncPositions{store};
    auto const stream_id = positions.take();
    auto statements = std::vector<PreparedStatement>{};
    statements.reserve(stale_positions.size() + changes.size() + 1U);
    // Replace, do not accumulate: drop each pair's earlier row in the same transaction. The DELETE names the whole
    // primary key, because the key starts with stream_id and nothing else indexes the table: by the pair alone it reads
    // every row (ADR-0898).
    for (auto const position : stale_positions)
    {
        auto const& stale = store.device_list_changes[position];
        statements.push_back(
            record_statement("delete_device_list_change",
                             "DELETE FROM device_list_changes WHERE stream_id = $1 AND observer_user_id = $2 AND "
                             "subject_user_id = $3",
                             {public_value(std::to_string(stale.stream_id)), public_value(stale.observer_user_id),
                              public_value(stale.subject_user_id)}));
    }
    for (auto& change : changes)
    {
        change.stream_id = stream_id;
        statements.push_back(
            record_statement("insert_device_list_change",
                             "INSERT INTO device_list_changes (stream_id, observer_user_id, subject_user_id, "
                             "change_type) VALUES ($1, $2, $3, $4)",
                             {public_value(std::to_string(change.stream_id)), public_value(change.observer_user_id),
                              public_value(change.subject_user_id), public_value(change.change_type)}));
    }
    if (!positions.commit(std::move(statements)))
    {
        return false;
    }
    erase_device_list_positions(store, std::move(stale_positions));
    for (auto& change : changes)
    {
        store.device_list_changes.push_back(std::move(change));
        auto const rows = store.device_list_changes.size();
        store.device_list_observer_index.note_appended(rows,
                                                       device_list_observer_group_of(store.device_list_changes.back()));
        store.device_list_pair_index.note_appended(rows, device_list_pair_group_of(store.device_list_changes.back()));
    }
    return true;
}

auto for_each_observer_device_list_change(PersistentStore const& store, std::string_view observer,
                                          std::function<void(PersistentDeviceListChange const&)> const& visit) -> void
{
    for (auto const position :
         positions_in_group(store.device_list_observer_index, store.device_list_changes, std::string{observer},
                            device_list_observer_group_of, store.device_list_rows_examined))
    {
        visit(store.device_list_changes[position]);
    }
}

[[nodiscard]] auto record_device_list_change(PersistentStore& store, PersistentDeviceListChange change) -> bool
{
    auto batch = std::vector<PersistentDeviceListChange>{};
    batch.push_back(std::move(change));
    return record_device_list_changes(store, std::move(batch));
}

namespace
{

    // The position in `store.presence_states` of `user_id`'s row, or nullopt, through the user index (ADR-0659). The
    // const and the mutable lookup both answer from it, so neither turns the other's pointer back into a position.
    [[nodiscard]] auto presence_position(PersistentStore const& store,
                                         std::string_view user_id) -> std::optional<std::size_t>
    {
        if (store.presence_user_index.in_step(store.presence_states.size()))
        {
            store.presence_rows_examined.add(1U);
            auto const position = store.presence_user_index.find(std::string{user_id});
            if (!position.has_value())
            {
                return std::nullopt;
            }
            if (*position < store.presence_states.size() && store.presence_states[*position].user_id == user_id)
            {
                return position;
            }
        }
        store.presence_rows_examined.add(store.presence_states.size());
        auto const found = std::ranges::find_if(store.presence_states, [user_id](PersistentPresence const& row) {
            return row.user_id == user_id;
        });
        if (found == store.presence_states.end())
        {
            return std::nullopt;
        }
        return static_cast<std::size_t>(std::ranges::distance(store.presence_states.begin(), found));
    }

} // namespace

[[nodiscard]] auto upsert_presence(PersistentStore& store, PersistentPresence state) -> bool
{
    auto states = std::vector<PersistentPresence>{};
    states.push_back(std::move(state));
    return upsert_presence_states(store, std::move(states));
}

[[nodiscard]] auto upsert_presence_states(PersistentStore& store, std::vector<PersistentPresence> states) -> bool
{
    if (std::ranges::any_of(states, [](PersistentPresence const& state) {
            return state.user_id.empty() || state.presence.empty();
        }))
    {
        return false;
    }
    if (states.empty())
    {
        return true;
    }
    auto positions = SyncPositions{store};
    auto statements = std::vector<PreparedStatement>{};
    statements.reserve(states.size() + 1U);
    for (auto& state : states)
    {
        state.stream_id = positions.take();
        statements.push_back(record_statement(
            "upsert_presence",
            "INSERT INTO presence_state (user_id, stream_id, presence, status_msg, last_active_ago, "
            "currently_active) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (user_id) DO UPDATE SET "
            "stream_id = $2, presence = $3, status_msg = $4, last_active_ago = $5, currently_active = $6",
            {public_value(state.user_id), public_value(std::to_string(state.stream_id)), public_value(state.presence),
             public_value(state.status_msg), public_value(std::to_string(state.last_active_ago)),
             public_value(state.currently_active ? "true" : "false")}));
    }
    if (!positions.commit(std::move(statements)))
    {
        return false;
    }
    sync_presence_index(store);
    for (auto& state : states)
    {
        if (auto* const current = find_mutable_presence_state(store, state.user_id); current != nullptr)
        {
            state.stored_active_at_ms.reset();
            *current = std::move(state);
            continue;
        }
        store.presence_states.push_back(std::move(state));
        store.presence_user_index.note_appended(store.presence_states.size(), store.presence_states.back().user_id);
    }
    return true;
}

[[nodiscard]] auto find_presence_state(PersistentStore const& store, std::string_view user_id)
    -> PersistentPresence const*
{
    auto const position = presence_position(store, user_id);
    return position.has_value() ? &store.presence_states[*position] : nullptr;
}

[[nodiscard]] auto find_mutable_presence_state(PersistentStore& store, std::string_view user_id) -> PersistentPresence*
{
    auto const position = presence_position(store, user_id);
    return position.has_value() ? &store.presence_states[*position] : nullptr;
}

[[nodiscard]] auto store_room_alias(PersistentStore& store, PersistentRoomAlias alias) -> bool
{
    if (alias.room_alias.empty() || alias.room_id.empty() || room_alias_exists(store, alias.room_alias) ||
        !room_exists(store, alias.room_id))
    {
        return false;
    }
    auto const statement = record_statement(
        "insert_room_alias", "INSERT INTO room_aliases (room_alias, room_id, creator_user_id) VALUES ($1, $2, $3)",
        {public_value(alias.room_alias), public_value(alias.room_id), public_value(alias.creator_user_id)});
    if (!record_and_persist(store, statement))
    {
        return false;
    }
    return store.room_aliases.insert(std::move(alias));
}

[[nodiscard]] auto find_room_alias(PersistentStore const& store, std::string_view room_alias)
    -> std::optional<PersistentRoomAlias>
{
    auto const* const found = store.room_aliases.find(room_alias);
    return found == nullptr ? std::nullopt : std::optional<PersistentRoomAlias>{*found};
}

[[nodiscard]] auto delete_room_alias(PersistentStore& store, std::string_view room_alias) -> bool
{
    if (!store.room_aliases.contains(room_alias))
    {
        return false;
    }
    if (!record_and_persist(store,
                            record_statement("delete_room_alias", "DELETE FROM room_aliases WHERE room_alias = $1",
                                             {public_value(std::string{room_alias})})))
    {
        return false;
    }
    return store.room_aliases.erase(room_alias);
}

[[nodiscard]] auto reassign_room_alias(PersistentStore& store, std::string_view room_alias,
                                       std::string_view new_room_id) -> bool
{
    if (!store.room_aliases.contains(room_alias) || !room_exists(store, std::string{new_room_id}))
    {
        return false;
    }
    if (!record_and_persist(
            store, record_statement("reassign_room_alias", "UPDATE room_aliases SET room_id = $2 WHERE room_alias = $1",
                                    {public_value(std::string{room_alias}), public_value(std::string{new_room_id})})))
    {
        return false;
    }
    return store.room_aliases.reassign(room_alias, new_room_id);
}

[[nodiscard]] auto persist_sync_stream_watermark(PersistentStore& store, std::uint64_t watermark) -> bool
{
    return record_and_persist(store, sync_stream_watermark_statement(watermark));
}

auto persist_stream_token_epoch(PersistentStore& store, std::uint64_t epoch) -> bool
{
    if (epoch == 0U)
    {
        return false;
    }
    if (!record_and_persist(store, record_statement("upsert_stream_token_epoch",
                                                    "INSERT INTO stream_token_epoch (singleton, epoch) VALUES (1, $1) "
                                                    "ON CONFLICT (singleton) DO UPDATE SET epoch = excluded.epoch",
                                                    {
                                                        {std::to_string(epoch), false}
    })))
    {
        return false;
    }
    store.stream_token_epoch = epoch;
    return true;
}

auto restore_sync_stream_id(PersistentStore& store) -> void
{
    auto observed = store.next_sync_stream_id;
    auto const consider = [&observed](std::uint64_t candidate) noexcept {
        if (candidate > observed)
        {
            observed = candidate;
        }
    };
    // account_data vector holds both global and per-room rows; both carry a
    // monotonic sync stream id and must be considered on restart.
    for (auto const& row : store.account_data)
    {
        consider(row.stream_id);
    }
    for (auto const& row : store.to_device_messages)
    {
        consider(row.stream_id);
    }
    for (auto const& row : store.device_list_changes)
    {
        consider(row.stream_id);
    }
    for (auto const& row : store.presence_states)
    {
        consider(row.stream_id);
    }
    for (auto const& row : store.receipts)
    {
        consider(row.stream_id);
    }
    store.next_sync_stream_id = observed;
    // Persist the floor so the watermark reflects the highest sync_stream_id
    // found in durable rows. This prevents fresh upgrades from starting the
    // counter at the table default ('0') and keeps restarts monotonic even if
    // no new sync-surface allocation happens immediately after startup.
    // A failure here costs nothing: next_sync_stream_id is already at `observed`, and the next restart derives
    // the same floor from the same durable rows. It is logged because the watermark is then behind the rows.
    if (!persist_sync_stream_watermark(store, observed))
    {
        log_diagnostic("sync_stream.watermark_restore_failed",
                       {
                           {"watermark", std::to_string(observed), false}
        },
                       observability::LogEventSeverity::error);
    }
}

[[nodiscard]] auto allocate_sync_stream_id(PersistentStore& store) -> std::uint64_t
{
    // ADR-0315: an id is never reused, because a row below a client's since token is not delivered and
    // a to-device row there is deleted as acknowledged. Without a transaction of its own, `SyncPositions` persists
    // the new high-water mark at once, so ephemeral sync surfaces (typing) cannot roll the counter backward across a
    // restart. A failed write is logged and the id is still issued (ADR-0540): most callers allocate after their own
    // commit, so refusing here would answer an error for work that is done.
    return SyncPositions{store}.take();
}

[[nodiscard]] auto allocate_sync_stream_ids(PersistentStore& store, std::size_t count) -> std::vector<std::uint64_t>
{
    auto const left = max_sync_stream_id - std::min(max_sync_stream_id, store.next_sync_stream_id);
    auto ids = std::vector<std::uint64_t>(static_cast<std::size_t>(std::min<std::uint64_t>(count, left)));
    auto positions = SyncPositions{store};
    std::ranges::generate(ids, [&positions] {
        return positions.take();
    });
    return ids;
}

[[nodiscard]] auto persist_event_stream_watermark(PersistentStore& store, std::uint64_t watermark) -> bool
{
    store.event_stream_watermark = watermark;
    return record_and_persist(
        store, record_statement("upsert_event_stream_watermark",
                                "INSERT INTO event_stream_watermark (singleton, watermark) VALUES (1, $1) "
                                "ON CONFLICT (singleton) DO UPDATE SET watermark = excluded.watermark",
                                {
                                    {std::to_string(watermark), false}
    }));
}

[[nodiscard]] auto store_filter(PersistentStore& store, PersistentFilter filter) -> bool
{
    if (filter.user_id.empty() || filter.filter_id.empty() || filter.json.empty())
    {
        return false;
    }
    auto const statement =
        record_statement("upsert_filter",
                         "INSERT INTO filters (user_id, filter_id, json) VALUES ($1, $2, $3) "
                         "ON CONFLICT (user_id, filter_id) DO UPDATE SET json = $3",
                         {public_value(filter.user_id), public_value(filter.filter_id), sensitive_value(filter.json)});
    if (!record_and_persist(store, statement))
    {
        return false;
    }
    // Keep the in-memory mirror in sync; replace existing entry if present.
    sync_filter_index(store);
    auto const existing = find_in_group(
        store.filter_user_index, store.filters, filter.user_id, filter_user_group_of,
        [&filter](PersistentFilter const& f) {
            return f.filter_id == filter.filter_id;
        },
        store.filter_rows_examined);
    if (existing.has_value())
    {
        store.filters[*existing] = std::move(filter);
        return true;
    }
    store.filters.push_back(std::move(filter));
    store.filter_user_index.note_appended(store.filters.size(), store.filters.back().user_id);
    return true;
}

[[nodiscard]] auto find_filter(PersistentStore const& store, std::string_view user_id, std::string_view filter_id)
    -> std::optional<PersistentFilter>
{
    auto const position = find_in_group(
        store.filter_user_index, store.filters, std::string{user_id}, filter_user_group_of,
        [filter_id](PersistentFilter const& f) {
            return f.filter_id == filter_id;
        },
        store.filter_rows_examined);
    return position.has_value() ? std::optional<PersistentFilter>{store.filters[*position]} : std::nullopt;
}

auto for_each_user_filter(PersistentStore const& store, std::string_view user_id,
                          std::function<void(PersistentFilter const&)> const& visit) -> void
{
    for (auto const position : positions_in_group(store.filter_user_index, store.filters, std::string{user_id},
                                                  filter_user_group_of, store.filter_rows_examined))
    {
        visit(store.filters[position]);
    }
}

[[nodiscard]] auto store_profile(PersistentStore& store, PersistentProfile profile) -> bool
{
    if (profile.user_id.empty())
    {
        return false;
    }
    auto const statement =
        record_statement("upsert_profile",
                         "INSERT INTO profiles (user_id, displayname, avatar_url, fields_json) VALUES ($1, $2, $3, $4) "
                         "ON CONFLICT (user_id) DO UPDATE SET displayname = $2, avatar_url = $3, fields_json = $4",
                         {public_value(profile.user_id), public_value(profile.displayname),
                          public_value(profile.avatar_url), public_value(profile.fields_json)});
    if (!record_and_persist(store, statement))
    {
        return false;
    }
    auto const existing = std::ranges::find_if(store.profiles, [&profile](PersistentProfile const& p) {
        return p.user_id == profile.user_id;
    });
    if (existing != store.profiles.end())
    {
        *existing = std::move(profile);
        return true;
    }
    store.profiles.push_back(std::move(profile));
    return true;
}

[[nodiscard]] auto find_profile(PersistentStore const& store, std::string_view user_id)
    -> std::optional<PersistentProfile>
{
    auto const it = std::ranges::find_if(store.profiles, [user_id](PersistentProfile const& p) {
        return p.user_id == user_id;
    });
    return it == store.profiles.end() ? std::nullopt : std::optional<PersistentProfile>{*it};
}

[[nodiscard]] auto store_account_threepid(PersistentStore& store, PersistentThreePidBinding binding) -> bool
{
    if (binding.user_id.empty() || binding.medium.empty() || binding.address.empty())
    {
        return false;
    }
    auto const statement = record_statement(
        "upsert_account_threepid",
        "INSERT INTO account_threepids (user_id, medium, address, country, id_server, added_at_ms, "
        "validated_at_ms, bound, client_secret, sid) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) "
        "ON CONFLICT (user_id, medium, address) DO UPDATE SET country = $4, id_server = $5, "
        "added_at_ms = $6, validated_at_ms = $7, bound = $8, client_secret = $9, sid = $10",
        {public_value(binding.user_id), public_value(binding.medium), public_value(binding.address),
         public_value(binding.country.value_or("")), public_value(binding.id_server.value_or("")),
         public_value(std::to_string(binding.added_at_ms)), public_value(std::to_string(binding.validated_at_ms)),
         public_value(binding.bound ? "true" : "false"),
         // M-08: client_secret/sid are the IS-delegated unbind auth-mode-2
         // credential pair (docs/threat-model.md). They must never surface in
         // a query trace or diagnostic log, so bind them sensitive like every
         // other secret value in this file (see sensitive_value() call sites
         // above).
         sensitive_value(binding.client_secret.value_or("")), sensitive_value(binding.sid.value_or(""))});
    if (!record_and_persist(store, statement))
    {
        return false;
    }
    // Keep the in-memory mirror in sync; replace the existing entry if present.
    auto const existing =
        std::ranges::find_if(store.account_threepids, [&binding](PersistentThreePidBinding const& current) {
            return current.user_id == binding.user_id && current.medium == binding.medium &&
                   current.address == binding.address;
        });
    if (existing != store.account_threepids.end())
    {
        *existing = std::move(binding);
        return true;
    }
    store.account_threepids.push_back(std::move(binding));
    return true;
}

[[nodiscard]] auto find_account_threepid(PersistentStore const& store, std::string_view user_id,
                                         std::string_view medium, std::string_view address)
    -> std::optional<PersistentThreePidBinding>
{
    auto const it = std::ranges::find_if(store.account_threepids, [&](PersistentThreePidBinding const& current) {
        return current.user_id == user_id && current.medium == medium && current.address == address;
    });
    return it == store.account_threepids.end() ? std::nullopt : std::optional<PersistentThreePidBinding>{*it};
}

[[nodiscard]] auto delete_account_threepid(PersistentStore& store, std::string_view user_id, std::string_view medium,
                                           std::string_view address) -> bool
{
    auto const existing = std::ranges::find_if(store.account_threepids, [&](PersistentThreePidBinding const& current) {
        return current.user_id == user_id && current.medium == medium && current.address == address;
    });
    if (existing == store.account_threepids.end())
    {
        return false;
    }
    if (!record_and_persist(store,
                            record_statement("delete_account_threepid",
                                             "DELETE FROM account_threepids WHERE user_id = $1 AND medium = $2 "
                                             "AND address = $3",
                                             {public_value(user_id), public_value(medium), public_value(address)})))
    {
        return false;
    }
    store.account_threepids.erase(existing);
    return true;
}

[[nodiscard]] auto store_pusher(PersistentStore& store, PersistentPusher pusher) -> bool
{
    if (pusher.user_id.empty() || pusher.app_id.empty() || pusher.pushkey.empty() || pusher.kind.empty())
    {
        return false;
    }
    auto const statement = record_statement(
        "upsert_pusher",
        "INSERT INTO pushers (user_id, app_id, pushkey, kind, app_display_name, device_display_name, "
        "profile_tag, lang, data_url, data_format, data_extra_json, device_id) VALUES ($1, $2, $3, $4, $5, $6, $7, "
        "$8, $9, $10, $11, $12) "
        "ON CONFLICT (user_id, app_id, pushkey) DO UPDATE SET kind = $4, app_display_name = $5, "
        "device_display_name = $6, profile_tag = $7, lang = $8, data_url = $9, data_format = $10, "
        "data_extra_json = $11, device_id = $12",
        {public_value(pusher.user_id), public_value(pusher.app_id), public_value(pusher.pushkey),
         public_value(pusher.kind), public_value(pusher.app_display_name), public_value(pusher.device_display_name),
         public_value(pusher.profile_tag), public_value(pusher.lang), public_value(pusher.data_url),
         public_value(pusher.data_format), public_value(pusher.data_extra_json), public_value(pusher.device_id)});
    if (!record_and_persist(store, statement))
    {
        return false;
    }
    // Keep the in-memory mirror in sync; replace the existing entry if present.
    auto const existing = std::ranges::find_if(store.pushers, [&pusher](PersistentPusher const& current) {
        return current.user_id == pusher.user_id && current.app_id == pusher.app_id &&
               current.pushkey == pusher.pushkey;
    });
    if (existing != store.pushers.end())
    {
        *existing = std::move(pusher);
        return true;
    }
    store.pushers.push_back(std::move(pusher));
    return true;
}

[[nodiscard]] auto find_pusher(PersistentStore const& store, std::string_view user_id, std::string_view app_id,
                               std::string_view pushkey) -> std::optional<PersistentPusher>
{
    auto const it = std::ranges::find_if(store.pushers, [&](PersistentPusher const& current) {
        return current.user_id == user_id && current.app_id == app_id && current.pushkey == pushkey;
    });
    return it == store.pushers.end() ? std::nullopt : std::optional<PersistentPusher>{*it};
}

[[nodiscard]] auto delete_pusher(PersistentStore& store, std::string_view user_id, std::string_view app_id,
                                 std::string_view pushkey) -> bool
{
    auto const existing = std::ranges::find_if(store.pushers, [&](PersistentPusher const& current) {
        return current.user_id == user_id && current.app_id == app_id && current.pushkey == pushkey;
    });
    if (existing == store.pushers.end())
    {
        return false;
    }
    if (!record_and_persist(store,
                            record_statement("delete_pusher",
                                             "DELETE FROM pushers WHERE user_id = $1 AND app_id = $2 "
                                             "AND pushkey = $3",
                                             {public_value(user_id), public_value(app_id), public_value(pushkey)})))
    {
        return false;
    }
    store.pushers.erase(existing);
    return true;
}

[[nodiscard]] auto list_pushers_for_user(PersistentStore const& store, std::string_view user_id)
    -> std::vector<PersistentPusher>
{
    auto result = std::vector<PersistentPusher>{};
    for (auto const& pusher : store.pushers)
    {
        if (pusher.user_id == user_id)
        {
            result.push_back(pusher);
        }
    }
    return result;
}

namespace
{

    [[nodiscard]] auto notification_index_in_step(PersistentStore const& store) noexcept -> bool
    {
        return store.notification_indexed_rows == store.notifications.size();
    }

    auto ensure_notification_index(PersistentStore& store) -> void
    {
        if (!notification_index_in_step(store))
        {
            rebuild_notification_index(store);
        }
    }

    // The positions of `user_id`'s rows, or nullptr when the index cannot be trusted for this user.
    [[nodiscard]] auto indexed_notification_positions(PersistentStore const& store, std::string_view user_id)
        -> std::vector<std::size_t> const*
    {
        if (!notification_index_in_step(store))
        {
            return nullptr;
        }
        auto const entry = store.notification_user_index.find(std::string{user_id});
        if (entry == store.notification_user_index.end())
        {
            return &no_positions;
        }
        auto const names_the_user = [&](std::size_t position) {
            return position < store.notifications.size() && store.notifications[position].user_id == user_id;
        };
        return std::ranges::all_of(entry->second, names_the_user) ? &entry->second : nullptr;
    }

    // Replaces the user's row for the same event, or appends. The index must be in step.
    auto upsert_notification_row(PersistentStore& store, PersistentNotification notification) -> void
    {
        auto& positions = store.notification_user_index[notification.user_id];
        for (auto const position : positions)
        {
            if (store.notifications[position].event_id == notification.event_id)
            {
                store.notifications[position] = std::move(notification);
                return;
            }
        }
        positions.push_back(store.notifications.size());
        store.notifications.push_back(std::move(notification));
        store.notification_indexed_rows = store.notifications.size();
    }

    // Removes one row by moving the last row into its place, so the cost does not grow with the table.
    auto erase_notification_row(PersistentStore& store, std::string const& user_id, std::string const& event_id) -> void
    {
        auto const entry = store.notification_user_index.find(user_id);
        if (entry == store.notification_user_index.end())
        {
            return;
        }
        auto& positions = entry->second;
        auto const found = std::ranges::find_if(positions, [&](std::size_t position) {
            return store.notifications[position].event_id == event_id;
        });
        if (found == positions.end())
        {
            return;
        }
        auto const position = *found;
        *found = positions.back();
        positions.pop_back();
        if (positions.empty())
        {
            store.notification_user_index.erase(entry);
        }
        auto const last = store.notifications.size() - 1U;
        if (position != last)
        {
            auto& moved_positions = store.notification_user_index[store.notifications[last].user_id];
            std::ranges::replace(moved_positions, last, position);
            store.notifications[position] = std::move(store.notifications[last]);
        }
        store.notifications.pop_back();
        store.notification_indexed_rows = store.notifications.size();
    }

    struct HeldNotification final
    {
        std::string event_id{};
        std::uint64_t stream_ordering{0U};
    };

} // namespace

auto rebuild_notification_index(PersistentStore& store) -> void
{
    store.notification_user_index.clear();
    for (auto position = std::size_t{0U}; position < store.notifications.size(); ++position)
    {
        store.notification_user_index[store.notifications[position].user_id].push_back(position);
    }
    store.notification_indexed_rows = store.notifications.size();
}

[[nodiscard]] auto store_notifications(PersistentStore& store, std::vector<PersistentNotification> notifications,
                                       std::size_t max_per_user) -> bool
{
    if (notifications.empty())
    {
        return true;
    }
    if (std::ranges::any_of(notifications, [](PersistentNotification const& notification) {
            return notification.user_id.empty() || notification.room_id.empty() || notification.event_id.empty();
        }))
    {
        return false;
    }
    ensure_notification_index(store);

    auto statements = std::vector<PreparedStatement>{};
    statements.reserve(notifications.size());
    // Each notified user's rows after the batch, to decide which are over the cap before anything is written.
    auto held_by_user = std::unordered_map<std::string, std::vector<HeldNotification>>{};
    auto users_in_order = std::vector<std::string>{};
    for (auto const& notification : notifications)
    {
        statements.push_back(record_statement(
            "upsert_notification",
            "INSERT INTO notifications (user_id, room_id, event_id, stream_ordering, ts, actions, profile_tag, "
            "highlight) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (user_id, event_id) DO UPDATE SET "
            "room_id = $2, stream_ordering = $4, ts = $5, actions = $6, profile_tag = $7, highlight = $8",
            {public_value(notification.user_id), public_value(notification.room_id),
             public_value(notification.event_id), public_value(std::to_string(notification.stream_ordering)),
             public_value(std::to_string(notification.ts)), public_value(notification.actions),
             public_value(notification.profile_tag), public_value(notification.highlight ? "true" : "false")}));
        auto [held, first_for_user] = held_by_user.try_emplace(notification.user_id);
        if (first_for_user)
        {
            users_in_order.push_back(notification.user_id);
            if (auto const* positions = indexed_notification_positions(store, notification.user_id);
                positions != nullptr)
            {
                store.notification_rows_examined.add(positions->size());
                for (auto const position : *positions)
                {
                    held->second.push_back(
                        {store.notifications[position].event_id, store.notifications[position].stream_ordering});
                }
            }
        }
        auto const same_event = std::ranges::find(held->second, notification.event_id, &HeldNotification::event_id);
        if (same_event != held->second.end())
        {
            same_event->stream_ordering = notification.stream_ordering;
        }
        else
        {
            held->second.push_back({notification.event_id, notification.stream_ordering});
        }
    }

    // Bound each user's history so it cannot grow without limit under sustained message volume: the oldest rows
    // beyond `max_per_user` go, in the same transaction as the rows that made them excess.
    auto victims = std::vector<std::pair<std::string, std::string>>{};
    for (auto const& user_id : users_in_order)
    {
        auto& held = held_by_user[user_id];
        if (held.size() <= max_per_user)
        {
            continue;
        }
        std::ranges::stable_sort(held, {}, &HeldNotification::stream_ordering);
        auto const excess = held.size() - max_per_user;
        for (auto index = std::size_t{0U}; index < excess; ++index)
        {
            victims.emplace_back(user_id, held[index].event_id);
            statements.push_back(record_statement("prune_notification",
                                                  "DELETE FROM notifications WHERE user_id = $1 AND event_id = $2",
                                                  {public_value(user_id), public_value(held[index].event_id)}));
        }
    }

    // One commit for the event's rows (ADR-0440). The mirror changes only after it, so a failed commit leaves the
    // in-memory rows and the database equal (CSAZ-10).
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    for (auto& notification : notifications)
    {
        upsert_notification_row(store, std::move(notification));
    }
    for (auto const& victim : victims)
    {
        erase_notification_row(store, victim.first, victim.second);
    }
    return true;
}

[[nodiscard]] auto store_notification(PersistentStore& store, PersistentNotification notification,
                                      std::size_t max_per_user) -> bool
{
    auto batch = std::vector<PersistentNotification>{};
    batch.push_back(std::move(notification));
    return store_notifications(store, std::move(batch), max_per_user);
}

[[nodiscard]] auto list_notifications_for_user(PersistentStore const& store, std::string_view user_id)
    -> std::vector<PersistentNotification>
{
    auto result = std::vector<PersistentNotification>{};
    if (auto const* positions = indexed_notification_positions(store, user_id); positions != nullptr)
    {
        store.notification_rows_examined.add(positions->size());
        result.reserve(positions->size());
        for (auto const position : *positions)
        {
            result.push_back(store.notifications[position]);
        }
        std::ranges::stable_sort(result, {}, &PersistentNotification::stream_ordering);
        return result;
    }
    store.notification_rows_examined.add(store.notifications.size());
    for (auto const& notification : store.notifications)
    {
        if (notification.user_id == user_id)
        {
            result.push_back(notification);
        }
    }
    return result;
}

namespace
{

    [[nodiscard]] auto openid_hash_of(PersistentOpenidToken const& row) -> std::string
    {
        return row.token_hash;
    }
    [[nodiscard]] auto openid_user_of(PersistentOpenidToken const& row) -> std::string
    {
        return row.user_id;
    }

    // A writer calls this first, so an index a direct edit of the vector left stale is rebuilt before it is relied on.
    auto sync_openid_indexes(PersistentStore& store) -> void
    {
        if (!store.openid_hash_index.in_step(store.openid_tokens.size()) ||
            !store.openid_user_index.in_step(store.openid_tokens.size()))
        {
            rebuild_openid_token_indexes(store);
        }
    }

    // Erases the rows at `positions` (any order, no repeats) by moving the last row into each gap, highest first,
    // and keeps both indexes in step. The indexes must be in step before the call.
    auto erase_openid_rows(PersistentStore& store, std::vector<std::size_t> positions) -> void
    {
        std::ranges::sort(positions, std::greater<>{});
        auto& rows = store.openid_tokens;
        for (auto const position : positions)
        {
            auto const old_count = rows.size();
            auto const erased_hash = rows[position].token_hash;
            auto const erased_user = rows[position].user_id;
            auto const last_hash = rows.back().token_hash;
            auto const last_user = rows.back().user_id;
            if (position + 1U != old_count)
            {
                rows[position] = std::move(rows.back());
            }
            rows.pop_back();
            store.openid_hash_index.erase_swap(position, erased_hash, last_hash, old_count);
            store.openid_user_index.erase_swap(position, erased_user, last_user, old_count);
        }
    }

    // The expiry as the epoch-millisecond text the column holds.
    [[nodiscard]] auto openid_ms(std::chrono::system_clock::time_point point) -> std::string
    {
        return std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(point.time_since_epoch()).count());
    }

} // namespace

auto rebuild_openid_token_indexes(PersistentStore& store) -> void
{
    store.openid_hash_index.rebuild(store.openid_tokens, openid_hash_of);
    store.openid_user_index.rebuild(store.openid_tokens, openid_user_of);
}

[[nodiscard]] auto find_openid_token(PersistentStore const& store, std::string const& token_hash)
    -> PersistentOpenidToken const*
{
    auto const& rows = store.openid_tokens;
    if (store.openid_hash_index.in_step(rows.size()))
    {
        store.openid_rows_examined.add(1U);
        auto const position = store.openid_hash_index.find(token_hash);
        if (!position.has_value())
        {
            return nullptr;
        }
        if (*position < rows.size() && rows[*position].token_hash == token_hash)
        {
            return &rows[*position];
        }
    }
    store.openid_rows_examined.add(rows.size());
    auto const found = std::ranges::find_if(rows, [&token_hash](PersistentOpenidToken const& row) {
        return row.token_hash == token_hash;
    });
    return found == rows.end() ? nullptr : &*found;
}

[[nodiscard]] auto store_openid_token(PersistentStore& store, PersistentOpenidToken token) -> bool
{
    if (token.user_id.empty() || !token_is_hash(token.token_hash))
    {
        return false;
    }
    auto const now = std::chrono::system_clock::now();
    if (token.expires_at <= now)
    {
        // Already expired: it would be swept at once, so it is never stored.
        return true;
    }
    sync_openid_indexes(store);
    auto& rows = store.openid_tokens;

    // Every expired row goes, whoever holds it. One pass over the rows, one statement however many there are.
    store.openid_rows_examined.add(rows.size());
    auto doomed = std::vector<std::size_t>{};
    for (auto position = std::size_t{0U}; position < rows.size(); ++position)
    {
        if (rows[position].expires_at <= now)
        {
            doomed.push_back(position);
        }
    }
    auto const expired_count = doomed.size();

    // The user's live rows beyond the cap, oldest first, are evicted so this one fits (ADR-0682).
    auto live = std::vector<std::size_t>{};
    for (auto const position :
         positions_in_group(store.openid_user_index, rows, token.user_id, openid_user_of, store.openid_rows_examined))
    {
        if (rows[position].expires_at > now)
        {
            live.push_back(position);
        }
    }
    std::ranges::sort(live, [&rows](std::size_t left, std::size_t right) {
        return rows[left].expires_at < rows[right].expires_at;
    });
    auto const keep = max_openid_tokens_per_user - 1U;
    auto evicted_hashes = std::vector<std::string>{};
    if (live.size() > keep)
    {
        for (auto index = std::size_t{0U}; index < live.size() - keep; ++index)
        {
            doomed.push_back(live[index]);
            evicted_hashes.push_back(rows[live[index]].token_hash);
        }
    }

    auto statements = std::vector<PreparedStatement>{};
    statements.push_back(record_statement(
        "insert_openid_token", "INSERT INTO openid_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, $3)",
        {public_value(token.user_id), sensitive_value(token.token_hash), public_value(openid_ms(token.expires_at))}));
    if (expired_count != 0U)
    {
        auto const integer = std::string{store.backend == PersistentStoreBackend::postgresql ? "BIGINT" : "INTEGER"};
        statements.push_back(record_statement("prune_openid_tokens",
                                              "DELETE FROM openid_tokens WHERE CAST(expires_at AS " + integer +
                                                  ") <= CAST($1 AS " + integer + ")",
                                              {public_value(openid_ms(now))}));
    }
    for (auto const& hash : evicted_hashes)
    {
        statements.push_back(record_statement("evict_openid_token", "DELETE FROM openid_tokens WHERE token_hash = $1",
                                              {sensitive_value(hash)}));
    }
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    erase_openid_rows(store, std::move(doomed));
    rows.push_back(token);
    store.openid_hash_index.note_appended(rows.size(), token.token_hash);
    store.openid_user_index.note_appended(rows.size(), token.user_id);
    return true;
}

[[nodiscard]] auto revoke_openid_tokens_for_user(PersistentStore& store, std::string_view user_id) -> bool
{
    sync_openid_indexes(store);
    auto const group = std::string{user_id};
    auto positions = positions_in_group(store.openid_user_index, store.openid_tokens, group, openid_user_of,
                                        store.openid_rows_examined);
    // Rows are mirrored into memory only after they were persisted, so no held row means no stored row.
    if (positions.empty())
    {
        return true;
    }
    if (!record_and_persist(store,
                            record_statement("revoke_openid_tokens_for_user",
                                             "DELETE FROM openid_tokens WHERE user_id = $1", {public_value(user_id)})))
    {
        return false;
    }
    erase_openid_rows(store, std::move(positions));
    return true;
}

[[nodiscard]] auto store_login_token(PersistentStore& store, PersistentLoginToken token) -> bool
{
    if (token.user_id.empty() || !token_is_hash(token.token_hash))
    {
        return false;
    }
    auto const expires_at_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(token.expires_at.time_since_epoch()).count();
    if (!record_and_persist(
            store, record_statement("insert_login_token",
                                    "INSERT INTO login_tokens (user_id, token_hash, expires_at, used) VALUES ($1, "
                                    "$2, $3, $4)",
                                    {public_value(token.user_id), sensitive_value(token.token_hash),
                                     public_value(std::to_string(expires_at_ms)),
                                     public_value(token.used ? "true" : "false")})))
    {
        return false;
    }
    store.login_tokens.push_back(token);

    // Retention: mirrors store_openid_token -- every insert sweeps every
    // already-expired-or-used row (not just this user's), since a login
    // token's natural retention bound is its own ~seconds-long expiry (or
    // single use) rather than a row count.
    auto const now = std::chrono::system_clock::now();
    auto stale_hashes = std::vector<std::string>{};
    for (auto const& row : store.login_tokens)
    {
        if (row.expires_at <= now || row.used)
        {
            stale_hashes.push_back(row.token_hash);
        }
    }
    for (auto const& stale_hash : stale_hashes)
    {
        std::ignore = record_and_persist(store, record_statement("prune_login_token",
                                                                 "DELETE FROM login_tokens WHERE token_hash = $1",
                                                                 {sensitive_value(stale_hash)}));
        auto const stale = std::ranges::find_if(store.login_tokens, [&](PersistentLoginToken const& current) {
            return current.token_hash == stale_hash;
        });
        if (stale != store.login_tokens.end())
        {
            store.login_tokens.erase(stale);
        }
    }
    return true;
}

[[nodiscard]] auto consume_login_token(PersistentStore& store, std::vector<std::string> const& candidate_hashes)
    -> std::optional<std::string>
{
    auto const now = std::chrono::system_clock::now();
    auto const matched = std::ranges::find_if(store.login_tokens, [&](PersistentLoginToken const& row) {
        if (row.used || row.expires_at <= now)
        {
            return false;
        }
        return std::ranges::any_of(candidate_hashes, [&](std::string const& candidate) {
            return crypto::constant_time_equal(row.token_hash, candidate);
        });
    });
    if (matched == store.login_tokens.end())
    {
        return std::nullopt;
    }
    // Mark used in the backend first; only flip the in-memory row (and hand
    // back the user_id) if that succeeds, so a persistence failure can never
    // leave the token silently redeemable a second time from memory alone.
    if (!record_and_persist(store, record_statement("consume_login_token",
                                                    "UPDATE login_tokens SET used = $1 WHERE token_hash = $2",
                                                    {
                                                        public_value("true"),
                                                        sensitive_value(matched->token_hash),
                                                    })))
    {
        return std::nullopt;
    }
    matched->used = true;
    return matched->user_id;
}

[[nodiscard]] auto find_appservice_txn_cursor(PersistentStore const& store, std::string_view appservice_id)
    -> PersistentAppserviceTxnCursor
{
    auto const it =
        std::ranges::find_if(store.appservice_txn_cursors, [appservice_id](PersistentAppserviceTxnCursor const& row) {
            return row.appservice_id == appservice_id;
        });
    if (it == store.appservice_txn_cursors.end())
    {
        // No row yet: the spec-correct starting state is "nothing delivered,
        // next fresh id is 1" -- not an error, since a freshly registered
        // appservice has no cursor row until its first delivery attempt.
        return PersistentAppserviceTxnCursor{std::string{appservice_id}, 1U, 0U, 0U, 0U};
    }
    return *it;
}

[[nodiscard]] auto store_appservice_txn_cursor(PersistentStore& store, PersistentAppserviceTxnCursor cursor) -> bool
{
    if (cursor.appservice_id.empty())
    {
        return false;
    }
    auto const statement = record_statement(
        "upsert_appservice_txn_cursor",
        "INSERT INTO appservice_txn_cursor (appservice_id, next_txn_id, delivered_stream_ordering, pending_txn_id, "
        "pending_stream_ordering) VALUES ($1, $2, $3, $4, $5) "
        "ON CONFLICT (appservice_id) DO UPDATE SET next_txn_id = $2, delivered_stream_ordering = $3, "
        "pending_txn_id = $4, pending_stream_ordering = $5",
        {public_value(cursor.appservice_id), public_value(std::to_string(cursor.next_txn_id)),
         public_value(std::to_string(cursor.delivered_stream_ordering)),
         public_value(std::to_string(cursor.pending_txn_id)),
         public_value(std::to_string(cursor.pending_stream_ordering))});
    if (!record_and_persist(store, statement))
    {
        return false;
    }
    auto const existing =
        std::ranges::find_if(store.appservice_txn_cursors, [&cursor](PersistentAppserviceTxnCursor const& current) {
            return current.appservice_id == cursor.appservice_id;
        });
    if (existing != store.appservice_txn_cursors.end())
    {
        *existing = std::move(cursor);
        return true;
    }
    store.appservice_txn_cursors.push_back(std::move(cursor));
    return true;
}

namespace
{

    // The outbox vector is sorted by (appservice_id, stream_ordering), compared
    // numerically: the columns are TEXT, so the backends' own ORDER BY would put
    // "10" before "9".
    [[nodiscard]] auto outbox_entry_precedes(PersistentAppserviceOutboxEntry const& entry,
                                             std::string_view appservice_id, std::uint64_t stream_ordering) noexcept
        -> bool
    {
        if (entry.appservice_id != appservice_id)
        {
            return entry.appservice_id < appservice_id;
        }
        return entry.stream_ordering < stream_ordering;
    }

    [[nodiscard]] auto outbox_lower_bound(std::vector<PersistentAppserviceOutboxEntry> const& outbox,
                                          std::string_view appservice_id, std::uint64_t stream_ordering)
    {
        // std::lower_bound, not the ranges one: the key is not an entry, and the ranges version
        // also demands the comparator accept two keys.
        return std::lower_bound(
            outbox.begin(), outbox.end(), std::pair{appservice_id, stream_ordering},
            [](PersistentAppserviceOutboxEntry const& entry, std::pair<std::string_view, std::uint64_t> const& key) {
                return outbox_entry_precedes(entry, key.first, key.second);
            });
    }

} // namespace

[[nodiscard]] auto enqueue_appservice_event(PersistentStore& store, PersistentAppserviceOutboxEntry entry) -> bool
{
    if (entry.appservice_id.empty() || entry.event_id.empty())
    {
        return false;
    }
    auto const position = outbox_lower_bound(store.appservice_outbox, entry.appservice_id, entry.stream_ordering);
    if (position != store.appservice_outbox.end() && position->appservice_id == entry.appservice_id &&
        position->stream_ordering == entry.stream_ordering)
    {
        return true; // already queued: the primary key is the only dedupe
    }
    auto const statement =
        record_statement("enqueue_appservice_event",
                         "INSERT INTO appservice_outbox (appservice_id, stream_ordering, event_id) VALUES ($1, $2, $3) "
                         "ON CONFLICT (appservice_id, stream_ordering) DO NOTHING",
                         {public_value(entry.appservice_id), public_value(std::to_string(entry.stream_ordering)),
                          public_value(entry.event_id)});
    if (!record_and_persist(store, statement))
    {
        return false;
    }
    store.appservice_outbox.insert(position, std::move(entry));
    return true;
}

[[nodiscard]] auto count_appservice_outbox_entries(PersistentStore const& store, std::string_view appservice_id)
    -> std::size_t
{
    // The vector is sorted by appservice_id first, so one appservice's rows are contiguous and two
    // binary searches bound them: this runs per event under runtime.mutex, so it must not scan.
    auto const first = outbox_lower_bound(store.appservice_outbox, appservice_id, 0U);
    auto const last = std::upper_bound(first, store.appservice_outbox.end(), appservice_id,
                                       [](std::string_view id, PersistentAppserviceOutboxEntry const& entry) {
                                           return id < entry.appservice_id;
                                       });
    return static_cast<std::size_t>(std::distance(first, last));
}

[[nodiscard]] auto has_appservice_outbox_entry(PersistentStore const& store, std::string_view appservice_id,
                                               std::uint64_t stream_ordering) -> bool
{
    auto const position = outbox_lower_bound(store.appservice_outbox, appservice_id, stream_ordering);
    return position != store.appservice_outbox.end() && position->appservice_id == appservice_id &&
           position->stream_ordering == stream_ordering;
}

namespace
{

    [[nodiscard]] auto same_directory_entry(PersistentAppserviceDirectoryEntry const& left,
                                            PersistentAppserviceDirectoryEntry const& right) noexcept -> bool
    {
        return left.appservice_id == right.appservice_id && left.network_id == right.network_id &&
               left.room_id == right.room_id;
    }

} // namespace

[[nodiscard]] auto set_appservice_directory_entry(PersistentStore& store, PersistentAppserviceDirectoryEntry entry,
                                                  bool listed) -> bool
{
    if (entry.appservice_id.empty() || entry.network_id.empty() || entry.room_id.empty())
    {
        return false;
    }
    auto const existing =
        std::ranges::find_if(store.appservice_directory, [&entry](PersistentAppserviceDirectoryEntry const& row) {
            return same_directory_entry(row, entry);
        });
    if (listed == (existing != store.appservice_directory.end()))
    {
        return true; // already in the requested state
    }
    auto const bound = std::vector<BoundValue>{public_value(entry.appservice_id), public_value(entry.network_id),
                                               public_value(entry.room_id)};
    auto const statement =
        listed ? record_statement("list_appservice_directory",
                                  "INSERT INTO appservice_directory (appservice_id, network_id, room_id) VALUES "
                                  "($1, $2, $3) ON CONFLICT (appservice_id, network_id, room_id) DO NOTHING",
                                  bound)
               : record_statement("unlist_appservice_directory",
                                  "DELETE FROM appservice_directory WHERE appservice_id = $1 AND network_id = $2 "
                                  "AND room_id = $3",
                                  bound);
    if (!record_and_persist(store, statement))
    {
        return false;
    }
    if (listed)
    {
        store.appservice_directory.push_back(std::move(entry));
    }
    else
    {
        store.appservice_directory.erase(existing);
    }
    return true;
}

[[nodiscard]] auto appservice_directory_contains(PersistentStore const& store, std::string_view appservice_id,
                                                 std::string_view network_id, std::string_view room_id) -> bool
{
    return std::ranges::any_of(store.appservice_directory, [&](PersistentAppserviceDirectoryEntry const& row) {
        return row.appservice_id == appservice_id && row.network_id == network_id && row.room_id == room_id;
    });
}

[[nodiscard]] auto find_first_appservice_outbox_entry(PersistentStore const& store, std::string_view appservice_id)
    -> std::optional<PersistentAppserviceOutboxEntry>
{
    auto const position = outbox_lower_bound(store.appservice_outbox, appservice_id, 0U);
    if (position == store.appservice_outbox.end() || position->appservice_id != appservice_id)
    {
        return std::nullopt;
    }
    return *position;
}

auto sort_appservice_outbox(PersistentStore& store) -> void
{
    std::ranges::sort(store.appservice_outbox,
                      [](PersistentAppserviceOutboxEntry const& left, PersistentAppserviceOutboxEntry const& right) {
                          return outbox_entry_precedes(left, right.appservice_id, right.stream_ordering);
                      });
}

auto sort_to_device_messages(PersistentStore& store) -> void
{
    std::ranges::stable_sort(store.to_device_messages, {}, &PersistentToDeviceMessage::stream_id);
}

[[nodiscard]] auto complete_appservice_delivery(PersistentStore& store, std::string_view appservice_id,
                                                std::uint64_t delivered_stream_ordering) -> bool
{
    if (appservice_id.empty())
    {
        return false;
    }
    auto cursor = find_appservice_txn_cursor(store, appservice_id);
    cursor.pending_txn_id = 0U;
    cursor.pending_stream_ordering = 0U;
    cursor.delivered_stream_ordering = std::max(cursor.delivered_stream_ordering, delivered_stream_ordering);

    auto const statements = std::vector<PreparedStatement>{
        record_statement("upsert_appservice_txn_cursor",
                         "INSERT INTO appservice_txn_cursor (appservice_id, next_txn_id, delivered_stream_ordering, "
                         "pending_txn_id, pending_stream_ordering) VALUES ($1, $2, $3, $4, $5) "
                         "ON CONFLICT (appservice_id) DO UPDATE SET next_txn_id = $2, delivered_stream_ordering = $3, "
                         "pending_txn_id = $4, pending_stream_ordering = $5",
                         {public_value(cursor.appservice_id), public_value(std::to_string(cursor.next_txn_id)),
                          public_value(std::to_string(cursor.delivered_stream_ordering)),
                          public_value(std::to_string(cursor.pending_txn_id)),
                          public_value(std::to_string(cursor.pending_stream_ordering))}),
        record_statement(
            "complete_appservice_outbox_entry",
            "DELETE FROM appservice_outbox WHERE appservice_id = $1 AND stream_ordering = $2",
            {public_value(std::string{appservice_id}), public_value(std::to_string(delivered_stream_ordering))}),
    };
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }

    // Memory follows the commit, never precedes it.
    auto const cursor_row =
        std::ranges::find_if(store.appservice_txn_cursors, [&cursor](PersistentAppserviceTxnCursor const& current) {
            return current.appservice_id == cursor.appservice_id;
        });
    if (cursor_row != store.appservice_txn_cursors.end())
    {
        *cursor_row = cursor;
    }
    else
    {
        store.appservice_txn_cursors.push_back(cursor);
    }
    auto const position = outbox_lower_bound(store.appservice_outbox, appservice_id, delivered_stream_ordering);
    if (position != store.appservice_outbox.end() && position->appservice_id == appservice_id &&
        position->stream_ordering == delivered_stream_ordering)
    {
        store.appservice_outbox.erase(position);
    }
    return true;
}

namespace
{

    // The strings of the top-level array member `key` of a PDU's JSON; empty when the member is missing
    // or not an array. Non-string elements are skipped.
    [[nodiscard]] auto top_level_string_array(canonicaljson::Value const& pdu, std::string_view key)
        -> std::vector<std::string>
    {
        auto result = std::vector<std::string>{};
        auto const* object = std::get_if<canonicaljson::Object>(&pdu.storage());
        if (object == nullptr)
        {
            return result;
        }
        for (auto const& member : *object)
        {
            if (member.key != key)
            {
                continue;
            }
            auto const* array = std::get_if<canonicaljson::Array>(&member.value->storage());
            if (array == nullptr)
            {
                break;
            }
            for (auto const& element : *array)
            {
                if (auto const* text = std::get_if<std::string>(&element.storage()); text != nullptr)
                {
                    result.push_back(*text);
                }
            }
            break;
        }
        return result;
    }

    // The event IDs a retained PDU is indexed under: the ones it is missing now. A PDU that is
    // retained although it is missing nothing (its state before it could not be resolved) is
    // indexed under everything it references, so an event it names arriving still wakes it.
    [[nodiscard]] auto awaited_event_ids(PersistentStore const& store, std::string_view pdu_json)
        -> std::vector<std::string>
    {
        auto const parsed = canonicaljson::parse_lossless(pdu_json);
        if (parsed.error != canonicaljson::ParseError::none)
        {
            return {};
        }
        auto auth = top_level_string_array(parsed.value, "auth_events");
        auto prev = top_level_string_array(parsed.value, "prev_events");
        auto missing = find_missing_event_references(store, auth, prev);
        auto awaited = std::move(missing.auth);
        awaited.insert(awaited.end(), std::make_move_iterator(missing.prev.begin()),
                       std::make_move_iterator(missing.prev.end()));
        if (awaited.empty())
        {
            awaited = std::move(auth);
            awaited.insert(awaited.end(), std::make_move_iterator(prev.begin()), std::make_move_iterator(prev.end()));
        }
        std::ranges::sort(awaited);
        awaited.erase(std::ranges::unique(awaited).begin(), awaited.end());
        return awaited;
    }

    auto unindex_deferred_pdu(DeferredPduAwaits& awaits, std::string_view event_id) -> void
    {
        auto const row = awaits.awaited_by_row.find(std::string{event_id});
        if (row == awaits.awaited_by_row.end())
        {
            return;
        }
        for (auto const& awaited : row->second)
        {
            auto const waiting = awaits.rows_by_awaited.find(awaited);
            if (waiting == awaits.rows_by_awaited.end())
            {
                continue;
            }
            waiting->second.erase(std::string{event_id});
            if (waiting->second.empty())
            {
                awaits.rows_by_awaited.erase(waiting);
            }
        }
        awaits.awaited_by_row.erase(row);
    }

    auto index_deferred_pdu(PersistentStore& store, PersistentDeferredPdu const& row) -> void
    {
        auto& awaits = store.deferred_pdu_awaits;
        unindex_deferred_pdu(awaits, row.event_id);
        auto awaited = awaited_event_ids(store, row.pdu_json);
        for (auto const& awaited_id : awaited)
        {
            awaits.rows_by_awaited[awaited_id].insert_or_assign(row.event_id, row.room_id);
        }
        awaits.awaited_by_row.insert_or_assign(row.event_id, std::move(awaited));
    }

} // namespace

[[nodiscard]] auto find_missing_event_references(PersistentStore const& store,
                                                 std::vector<std::string> const& auth_event_ids,
                                                 std::vector<std::string> const& prev_event_ids)
    -> MissingEventReferences
{
    auto missing = MissingEventReferences{};
    for (auto const& id : auth_event_ids)
    {
        if (!store.events.contains(id))
        {
            missing.auth.push_back(id);
        }
    }
    for (auto const& id : prev_event_ids)
    {
        if (!store.events.contains(id) || !store.event_state_groups.contains(id))
        {
            missing.prev.push_back(id);
        }
    }
    return missing;
}

[[nodiscard]] auto find_event_in_other_room(PersistentStore const& store, std::string_view room_id,
                                            std::vector<std::string> const& event_ids) -> std::optional<std::string>
{
    for (auto const& id : event_ids)
    {
        auto const found = store.events.find(id);
        if (found != store.events.end() && found->room_id != room_id)
        {
            return id;
        }
    }
    return std::nullopt;
}

auto rebuild_deferred_pdu_awaits(PersistentStore& store) -> void
{
    store.deferred_pdu_awaits = DeferredPduAwaits{};
    for (auto const& row : store.deferred_pdus)
    {
        index_deferred_pdu(store, row);
    }
    store.deferred_pdu_awaits.indexed_rows = store.deferred_pdus.size();
}

[[nodiscard]] auto take_deferred_pdus_awaiting(PersistentStore& store, std::string_view room_id,
                                               std::string_view event_id) -> std::vector<std::string>
{
    if (store.deferred_pdu_awaits.indexed_rows != store.deferred_pdus.size())
    {
        rebuild_deferred_pdu_awaits(store);
    }
    auto& awaits = store.deferred_pdu_awaits;
    auto woken = std::vector<std::string>{};
    auto const waiting = awaits.rows_by_awaited.find(std::string{event_id});
    if (waiting == awaits.rows_by_awaited.end())
    {
        return woken;
    }
    for (auto it = waiting->second.begin(); it != waiting->second.end();)
    {
        if (it->second != room_id || it->first == event_id)
        {
            ++it;
            continue;
        }
        woken.push_back(it->first);
        if (auto const row = awaits.awaited_by_row.find(it->first); row != awaits.awaited_by_row.end())
        {
            std::erase(row->second, std::string{event_id});
        }
        it = waiting->second.erase(it);
    }
    if (waiting->second.empty())
    {
        awaits.rows_by_awaited.erase(waiting);
    }
    return woken;
}

[[nodiscard]] auto upsert_deferred_pdu(PersistentStore& store, PersistentDeferredPdu pdu) -> DeferredPduUpsert
{
    if (pdu.event_id.empty() || pdu.room_id.empty())
    {
        return DeferredPduUpsert::persistence_failed;
    }
    auto const existing = std::ranges::find_if(store.deferred_pdus, [&pdu](PersistentDeferredPdu const& row) {
        return row.event_id == pdu.event_id;
    });
    if (existing == store.deferred_pdus.end())
    {
        auto in_room = std::size_t{0U};
        auto json_bytes = std::size_t{0U};
        for (auto const& row : store.deferred_pdus)
        {
            if (row.room_id == pdu.room_id)
            {
                ++in_room;
            }
            json_bytes += row.pdu_json.size();
        }
        if (in_room >= max_deferred_pdus_per_room || store.deferred_pdus.size() >= max_deferred_pdus_total ||
            pdu.pdu_json.size() > max_deferred_pdu_json_bytes ||
            json_bytes > max_deferred_pdu_json_bytes - pdu.pdu_json.size())
        {
            return DeferredPduUpsert::refused_full;
        }
    }
    // An update keeps the first receive time and the PDU as first retained:
    // only the origin and the attempt count change.
    auto const statement = record_statement(
        "upsert_deferred_pdu",
        "INSERT INTO deferred_pdus (event_id, room_id, origin, pdu_json, received_at_ms, attempts) "
        "VALUES ($1, $2, $3, $4, $5, $6) "
        "ON CONFLICT (event_id) DO UPDATE SET origin = $3, attempts = $6",
        {public_value(pdu.event_id), public_value(pdu.room_id), public_value(pdu.origin), public_value(pdu.pdu_json),
         public_value(std::to_string(pdu.received_at_ms)), public_value(std::to_string(pdu.attempts))});
    if (!record_and_persist(store, statement))
    {
        return DeferredPduUpsert::persistence_failed;
    }
    // Index the row by what it is missing now (an update re-derives it: some of what it waited for may
    // have arrived). If a caller left the index behind the rows, rebuild all of it instead.
    auto const index_was_current = store.deferred_pdu_awaits.indexed_rows == store.deferred_pdus.size();
    if (existing != store.deferred_pdus.end())
    {
        existing->origin = std::move(pdu.origin);
        existing->attempts = pdu.attempts;
        if (index_was_current)
        {
            index_deferred_pdu(store, *existing);
        }
        else
        {
            rebuild_deferred_pdu_awaits(store);
        }
        return DeferredPduUpsert::updated;
    }
    store.deferred_pdus.push_back(std::move(pdu));
    if (index_was_current)
    {
        index_deferred_pdu(store, store.deferred_pdus.back());
        store.deferred_pdu_awaits.indexed_rows = store.deferred_pdus.size();
    }
    else
    {
        rebuild_deferred_pdu_awaits(store);
    }
    return DeferredPduUpsert::inserted;
}

[[nodiscard]] auto remove_deferred_pdu(PersistentStore& store, std::string_view event_id) -> bool
{
    auto const existing = std::ranges::find_if(store.deferred_pdus, [event_id](PersistentDeferredPdu const& row) {
        return row.event_id == event_id;
    });
    if (existing == store.deferred_pdus.end())
    {
        return false;
    }
    if (!record_and_persist(store,
                            record_statement("delete_deferred_pdu", "DELETE FROM deferred_pdus WHERE event_id = $1",
                                             {public_value(event_id)})))
    {
        return false;
    }
    auto const index_was_current = store.deferred_pdu_awaits.indexed_rows == store.deferred_pdus.size();
    unindex_deferred_pdu(store.deferred_pdu_awaits, event_id);
    store.deferred_pdus.erase(existing);
    if (index_was_current)
    {
        store.deferred_pdu_awaits.indexed_rows = store.deferred_pdus.size();
    }
    return true;
}

[[nodiscard]] auto list_deferred_pdus(PersistentStore const& store) -> std::vector<PersistentDeferredPdu>
{
    return store.deferred_pdus;
}

[[nodiscard]] auto deferred_pdus_for_room(PersistentStore const& store, std::string_view room_id)
    -> std::vector<PersistentDeferredPdu>
{
    auto rows = std::vector<PersistentDeferredPdu>{};
    for (auto const& row : store.deferred_pdus)
    {
        if (row.room_id == room_id)
        {
            rows.push_back(row);
        }
    }
    return rows;
}

[[nodiscard]] auto update_profile_displayname(PersistentStore& store, std::string_view user_id,
                                              std::string_view displayname) -> bool
{
    auto const it = std::ranges::find_if(store.profiles, [user_id](PersistentProfile const& p) {
        return p.user_id == user_id;
    });
    if (it == store.profiles.end())
    {
        return false;
    }
    auto const statement =
        record_statement("update_profile_displayname", "UPDATE profiles SET displayname = $2 WHERE user_id = $1",
                         {public_value(std::string{user_id}), public_value(std::string{displayname})});
    if (!record_and_persist(store, statement))
    {
        return false;
    }
    it->displayname = std::string{displayname};
    return true;
}

[[nodiscard]] auto update_profile_fields(PersistentStore& store, std::string_view user_id, std::string_view fields_json)
    -> bool
{
    auto const it = std::ranges::find_if(store.profiles, [user_id](PersistentProfile const& p) {
        return p.user_id == user_id;
    });
    if (it == store.profiles.end())
    {
        return false;
    }
    auto const statement =
        record_statement("update_profile_fields", "UPDATE profiles SET fields_json = $2 WHERE user_id = $1",
                         {public_value(std::string{user_id}), public_value(std::string{fields_json})});
    if (!record_and_persist(store, statement))
    {
        return false;
    }
    it->fields_json = std::string{fields_json};
    return true;
}

[[nodiscard]] auto update_profile_avatar_url(PersistentStore& store, std::string_view user_id,
                                             std::string_view avatar_url) -> bool
{
    auto const it = std::ranges::find_if(store.profiles, [user_id](PersistentProfile const& p) {
        return p.user_id == user_id;
    });
    if (it == store.profiles.end())
    {
        return false;
    }
    auto const statement =
        record_statement("update_profile_avatar_url", "UPDATE profiles SET avatar_url = $2 WHERE user_id = $1",
                         {public_value(std::string{user_id}), public_value(std::string{avatar_url})});
    if (!record_and_persist(store, statement))
    {
        return false;
    }
    it->avatar_url = std::string{avatar_url};
    return true;
}

[[nodiscard]] auto find_client_txn_event_id(PersistentStore const& store, std::string_view user_id,
                                            std::string_view device_id, std::string_view room_id,
                                            std::string_view event_type, std::string_view txn_id)
    -> std::optional<std::string>
{
    auto const matches = [&](PersistentClientTxnRecord const& r) {
        return r.user_id == user_id && r.device_id == device_id && r.room_id == room_id && r.event_type == event_type &&
               r.txn_id == txn_id;
    };
    if (store.client_txn_indexed_rows == store.client_txn_ids.size())
    {
        auto const entry =
            store.client_txn_key_index.find(client_txn_key(user_id, device_id, room_id, event_type, txn_id));
        if (entry == store.client_txn_key_index.end())
        {
            return std::nullopt;
        }
        if (entry->second < store.client_txn_ids.size() && matches(store.client_txn_ids[entry->second]))
        {
            return store.client_txn_ids[entry->second].event_id;
        }
        // An index that disagrees with its records is not trusted: scan.
    }
    auto const it = std::ranges::find_if(store.client_txn_ids, matches);
    if (it == store.client_txn_ids.end())
    {
        return std::nullopt;
    }
    return it->event_id;
}

[[nodiscard]] auto prune_to_device_client_txns(PersistentStore& store, std::uint64_t cutoff_ms) -> std::size_t
{
    auto const expired = [cutoff_ms](PersistentClientTxnRecord const& record) {
        return record.room_id.empty() && record.created_at_ms < cutoff_ms;
    };
    if (!std::ranges::any_of(store.client_txn_ids, expired))
    {
        return 0U;
    }
    // The column is text, so the comparison is numeric on both sides. The database goes first: a failed write
    // leaves memory as it was, and the next sweep tries again.
    if (!record_and_persist(store, record_statement("delete_expired_to_device_client_txns",
                                                    "DELETE FROM client_txn_ids WHERE room_id = '' AND "
                                                    "CAST(created_at_ms AS BIGINT) < CAST($1 AS BIGINT)",
                                                    {public_value(std::to_string(cutoff_ms))})))
    {
        return 0U;
    }
    auto const removed = std::erase_if(store.client_txn_ids, expired);
    rebuild_client_txn_index(store);
    return removed;
}

auto rebuild_client_txn_index(PersistentStore& store) -> void
{
    store.client_txn_event_index.clear();
    store.client_txn_key_index.clear();
    store.client_txn_key_index.reserve(store.client_txn_ids.size());
    store.client_txn_event_index.reserve(store.client_txn_ids.size());
    for (auto position = std::size_t{0U}; position < store.client_txn_ids.size(); ++position)
    {
        index_client_txn(store, position);
    }
    store.client_txn_indexed_rows = store.client_txn_ids.size();
}

[[nodiscard]] auto find_client_txn_by_event_id(PersistentStore const& store, std::string_view event_id)
    -> PersistentClientTxnRecord const*
{
    if (event_id.empty())
    {
        return nullptr;
    }
    if (store.client_txn_indexed_rows == store.client_txn_ids.size())
    {
        auto const entry = store.client_txn_event_index.find(std::string{event_id});
        if (entry == store.client_txn_event_index.end())
        {
            return nullptr;
        }
        if (entry->second < store.client_txn_ids.size() && store.client_txn_ids[entry->second].event_id == event_id)
        {
            return &store.client_txn_ids[entry->second];
        }
        // An index that disagrees with its records is not trusted: scan.
    }
    auto const it = std::ranges::find_if(store.client_txn_ids, [&](PersistentClientTxnRecord const& record) {
        return record.event_id == event_id;
    });
    return it == store.client_txn_ids.end() ? nullptr : &*it;
}

[[nodiscard]] auto store_client_txn(PersistentStore& store, PersistentClientTxnRecord record) -> bool
{
    if (record.user_id.empty() || record.event_type.empty() || record.txn_id.empty())
    {
        return false;
    }
    // If already recorded (concurrent retry), the original wins — do not overwrite.
    if (find_client_txn_event_id(store, record.user_id, record.device_id, record.room_id, record.event_type,
                                 record.txn_id)
            .has_value())
    {
        return true;
    }
    stamp_client_txn(record);
    if (!record_and_persist(store, insert_client_txn_statement(record)))
    {
        return false;
    }
    append_client_txn(store, std::move(record));
    return true;
}

[[nodiscard]] auto committed_transaction_count(PersistentStore const& store) -> std::uint64_t
{
    auto const lk = store.statement_capture_mutex.acquire();
    return store.committed_transactions;
}

auto enable_statement_capture(PersistentStore& store, std::size_t capacity) -> void
{
    auto const lk = store.statement_capture_mutex.acquire();
    store.statement_capture_capacity = std::min(capacity, max_statement_capture_capacity);
    drop_oldest_captured_statements(store);
}

auto force_next_persist_failures(PersistentStore& store, std::size_t count) -> void
{
    store.force_next_persist_failures = count;
}

auto force_persist_failure_for_statement(PersistentStore& store, std::string_view statement_name) -> void
{
    store.force_failure_statement_names.emplace(std::string{statement_name});
}

[[nodiscard]] auto sensitive_values_are_redacted(PersistentStore const& store) noexcept -> bool
{
    auto const lk = store.statement_capture_mutex.acquire();
    if (store.statement_capture_capacity == 0U)
    {
        return false;
    }
    for (auto const& statement : store.captured_statements)
    {
        for (auto const& value : statement.parameters)
        {
            if ((value.value.find("token") != std::string::npos || value.value.find("secret") != std::string::npos) &&
                !value.sensitive)
            {
                return false;
            }
        }
    }
    return true;
}

auto repair_missing_state_entries(PersistentStore& store) -> std::size_t
{
    // Older code in ingest_send_join_state and the auth-chain loop detected state
    // events by !parsed.event.state_key.empty(). Events with state_key="" (such as
    // m.room.create, m.room.join_rules, m.room.power_levels) were stored in
    // store.events but never registered in store.state. This causes
    // build_pdu_auth_event_map to find no create event, so auth step 2 fails for
    // every subsequent federated PDU in rooms joined with the old code.
    //
    // This function scans all events, identifies any that are state events (JSON
    // has a "state_key" field) but lack a store.state entry, and creates those
    // entries. For each (room_id, event_type, state_key) tuple with no entry the
    // highest-stream-ordering event is chosen as the current state.
    //
    // ADR-0957: it runs at every start, so it costs one index lookup for each stored state event and one commit,
    // however many rows there are and whoever wrote them.
    if (store.state_indexed_rows != store.state.size())
    {
        rebuild_state_index(store);
    }

    // A row to add, and the stream ordering of the event it names.
    struct MissingRow final
    {
        PersistentStateEvent row{};
        std::uint64_t stream_ordering{0U};
    };
    auto missing = std::unordered_map<std::string, MissingRow>{};
    for (auto const& event : store.events)
    {
        // FED-1 (ADR-0083): only an accepted event can be current state. An
        // outlier (a send_join auth-chain event, a backfilled event) or a
        // rejected or soft-failed event is stored without a state row on
        // purpose; this repair must not promote it on the next restart. The
        // legacy rows this repair exists for predate the status column and
        // read back as its default, "accepted".
        if (event.status != "accepted")
        {
            continue;
        }
        auto state_key = top_level_json_string_field(event.json, "state_key");
        if (!state_key.has_value())
        {
            continue; // state_key field absent — not a state event
        }
        auto event_type = top_level_json_string_field(event.json, "type");
        if (!event_type.has_value() || event_type->empty() ||
            find_current_state_event_id(store, event.room_id, *event_type, *state_key).has_value())
        {
            continue;
        }
        auto& newest = missing[composite_key({event.room_id, *event_type, *state_key})];
        if (newest.row.event_id.empty() || event.stream_ordering > newest.stream_ordering)
        {
            newest = {
                {event.room_id, std::move(*event_type), std::move(*state_key), event.event_id},
                event.stream_ordering
            };
        }
    }

    auto repairs = std::vector<PreparedCurrentState>{};
    auto statements = std::vector<PreparedStatement>{};
    for (auto& [key, found] : missing)
    {
        // The state after this event is recorded, so the row is missing because the resolution of the room's forward
        // extremities took the key out (ADR-0615), and putting it back would undo that.
        if (find_event_state_group(store, found.row.event_id).has_value() ||
            !state_matches_stored_event(store, found.row))
        {
            continue;
        }
        auto repair = prepare_current_state(std::move(found.row), {});
        statements.insert(statements.end(), repair.statements.begin(), repair.statements.end());
        repairs.push_back(std::move(repair));
    }
    if (repairs.empty() || !commit_persistent_transaction(store, statements))
    {
        return 0U;
    }
    for (auto const& repair : repairs)
    {
        apply_current_state(store, repair);
    }
    return repairs.size();
}

} // namespace merovingian::database
