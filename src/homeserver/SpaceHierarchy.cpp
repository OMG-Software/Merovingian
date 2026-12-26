// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/SpaceHierarchy.hpp"

#include "merovingian/auth/Identity.hpp"
#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/ObjectMember.hpp"
#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/core/ParseMemoryGate.hpp"
#include "merovingian/core/QueryParams.hpp"
#include "merovingian/core/SecretBuffer.hpp"
#include "merovingian/crypto/Encoding.hpp"
#include "merovingian/crypto/GenericHash.hpp"
#include "merovingian/database/ExaminedRows.hpp"
#include "merovingian/database/PersistentMembership.hpp"
#include "merovingian/database/PersistentStateEvent.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/federation/OutboundTransactionSupport.hpp"
#include "merovingian/federation/Security.hpp"
#include "merovingian/homeserver/BoundedOutboundLimits.hpp"
#include "merovingian/homeserver/ClientOutboundProxy.hpp"
#include "merovingian/homeserver/LocalHttpRouter.hpp"
#include "merovingian/homeserver/OutboundDeadline.hpp"
#include "merovingian/homeserver/PublicRoomField.hpp"
#include "merovingian/homeserver/PublicRoomReadCost.hpp"
#include "merovingian/homeserver/PublicRoomSummaryCache.hpp"
#include "merovingian/homeserver/RestrictedJoin.hpp"
#include "merovingian/homeserver/RoomService.hpp"
#include "merovingian/homeserver/RuntimeLockRelease.hpp"
#include "merovingian/homeserver/SpaceHierarchyRequest.hpp"
#include "merovingian/homeserver/SpaceHierarchyResult.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <ranges>
#include <span>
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
namespace
{

    // ---- Small canonical-JSON convenience builders ----------------------------

    [[nodiscard]] auto json_str(std::string_view value) -> canonicaljson::Value
    {
        return canonicaljson::Value{std::string{value}};
    }

    [[nodiscard]] auto json_int(std::int64_t value) -> canonicaljson::Value
    {
        return canonicaljson::Value{value};
    }

    [[nodiscard]] auto json_bool(bool value) -> canonicaljson::Value
    {
        return canonicaljson::Value{value};
    }

    [[nodiscard]] auto json_arr(canonicaljson::Array items) -> canonicaljson::Value
    {
        return canonicaljson::Value{std::move(items)};
    }

    [[nodiscard]] auto json_obj(canonicaljson::Object members) -> canonicaljson::Value
    {
        return canonicaljson::Value{std::move(members)};
    }

    [[nodiscard]] auto json_member(std::string key, canonicaljson::Value value) -> canonicaljson::ObjectMember
    {
        return canonicaljson::make_member(std::move(key), std::move(value));
    }

    // ---- Canonical-JSON object accessors --------------------------------------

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

    [[nodiscard]] auto int_member(canonicaljson::Object const& object, std::string_view key) noexcept
        -> std::int64_t const*
    {
        auto const* value = object_member(object, key);
        return value == nullptr ? nullptr : std::get_if<std::int64_t>(&value->storage());
    }

    [[nodiscard]] auto bool_member(canonicaljson::Object const& object, std::string_view key) noexcept -> bool const*
    {
        auto const* value = object_member(object, key);
        return value == nullptr ? nullptr : std::get_if<bool>(&value->storage());
    }

    [[nodiscard]] auto object_member_as_object(canonicaljson::Object const& object, std::string_view key) noexcept
        -> canonicaljson::Object const*
    {
        auto const* value = object_member(object, key);
        return value == nullptr ? nullptr : std::get_if<canonicaljson::Object>(&value->storage());
    }

    [[nodiscard]] auto object_member_as_array(canonicaljson::Object const& object, std::string_view key) noexcept
        -> canonicaljson::Array const*
    {
        auto const* value = object_member(object, key);
        return value == nullptr ? nullptr : std::get_if<canonicaljson::Array>(&value->storage());
    }

    // ---- Base64url codec for pagination tokens ----------------------------------

    [[nodiscard]] auto base64url_encode(std::string_view input) -> std::string
    {
        auto const encoded = crypto::base64_urlsafe_encode(input);
        return encoded.value_or("");
    }

    [[nodiscard]] auto base64url_decode(std::string_view input) -> std::string
    {
        auto const decoded = crypto::base64_urlsafe_decode(input);
        return decoded.value_or("");
    }

    // ---- Bounded reads of room state ------------------------------------------

    // JSON text of a value, or nullopt when it cannot be written as JSON.
    [[nodiscard]] auto json_text(canonicaljson::Value const& value) -> std::optional<std::string>
    {
        auto serialized = canonicaljson::serialize_canonical(value);
        if (serialized.error != canonicaljson::CanonicalJsonError::none)
        {
            return std::nullopt;
        }
        return std::move(serialized.output);
    }

    // A JSON object under construction: each key with the text of its value. The answer is put together from text, so
    // no parsed state event outlives its own read (ADR-0902). The order of the map is the order of canonical JSON.
    using JsonFields = std::map<std::string, std::string, std::less<>>;

    auto add_field(JsonFields& fields, std::string key, canonicaljson::Value const& value) -> void
    {
        if (auto text = json_text(value); text.has_value())
        {
            fields.insert_or_assign(std::move(key), std::move(*text));
        }
    }

    // `fields` as JSON text. The keys are this file's own literals, none of which needs escaping.
    [[nodiscard]] auto json_object_text(JsonFields const& fields) -> std::string
    {
        auto text = std::string{"{"};
        for (auto const& [key, value] : fields)
        {
            if (text.size() > 1U)
            {
                text += ',';
            }
            text += '"';
            text += key;
            text += "\":";
            text += value;
        }
        text += '}';
        return text;
    }

    [[nodiscard]] auto json_array_text(std::vector<std::string> const& items) -> std::string
    {
        auto text = std::string{"["};
        for (auto const& item : items)
        {
            if (text.size() > 1U)
            {
                text += ',';
            }
            text += item;
        }
        text += ']';
        return text;
    }

    // What one request may still read, max_hierarchy_state_bytes and max_hierarchy_state_values at the start (ADR-0902,
    // ADR-0981). An event or a remote answer is charged before it is parsed, for its size and for the values it can
    // hold. One read of a request, and only one, may cost more than is left: it is what lets a page get past the place
    // it starts at, whatever stands there. `require_payment` ends that.
    class ReadBudget final
    {
    public:
        [[nodiscard]] auto charge(PublicRoomReadCost const& cost) noexcept -> bool
        {
            if (!affords(cost) && m_may_overdraw)
            {
                m_may_overdraw = false;
                m_read += cost.bytes;
                m_remaining.bytes -= std::min(m_remaining.bytes, cost.bytes);
                m_remaining.values -= std::min(m_remaining.values, cost.values);
                return true;
            }
            return charge_within(cost);
        }

        // For reads whose number another user or server decides: these never overdraw.
        [[nodiscard]] auto charge_within(PublicRoomReadCost const& cost) noexcept -> bool
        {
            if (!affords(cost))
            {
                m_exhausted = true;
                return false;
            }
            m_read += cost.bytes;
            m_remaining.bytes -= cost.bytes;
            m_remaining.values -= cost.values;
            return true;
        }

        // For the answer of another server, which leaves `membership_reserve` of what is left. The access rule in the
        // answer still has to be checked against the user's memberships.
        [[nodiscard]] auto charge_answer(PublicRoomReadCost const& cost) noexcept -> bool
        {
            auto const kept = PublicRoomReadCost{std::min(m_remaining.bytes, membership_reserve.bytes),
                                                 std::min(m_remaining.values, membership_reserve.values)};
            m_remaining.bytes -= kept.bytes;
            m_remaining.values -= kept.values;
            auto const paid = charge(cost);
            m_remaining.bytes += kept.bytes;
            m_remaining.values += kept.values;
            return paid;
        }

        // Nothing may overdraw from here on, and `exhausted` tells of the reads after this only.
        auto require_payment() noexcept -> void
        {
            m_may_overdraw = false;
            m_exhausted = false;
        }

        // True once a read was refused.
        [[nodiscard]] auto exhausted() const noexcept -> bool
        {
            return m_exhausted;
        }

        [[nodiscard]] auto bytes_read() const noexcept -> std::size_t
        {
            return m_read;
        }

    private:
        [[nodiscard]] auto affords(PublicRoomReadCost const& cost) const noexcept -> bool
        {
            return cost.bytes <= m_remaining.bytes && cost.values <= m_remaining.values;
        }

        // Two member events of the largest size, or some 250 ordinary ones.
        static constexpr auto membership_reserve =
            PublicRoomReadCost{std::uint64_t{128U} * 1024U, std::uint64_t{16U} * 1024U};

        PublicRoomReadCost m_remaining{max_hierarchy_state_bytes, max_hierarchy_state_values};
        std::size_t m_read{0U};
        bool m_may_overdraw{true};
        bool m_exhausted{false};
    };

    [[nodiscard]] auto find_event(database::PersistentStore const& store, std::string_view event_id)
        -> database::PersistentEvent const*
    {
        auto const found = store.events.find(event_id);
        return found == store.events.end() ? nullptr : &*found;
    }

    // The room's current state event of this type and key: one indexed lookup (ADR-0344), not a scan.
    [[nodiscard]] auto find_state_event(database::PersistentStore const& store, std::string_view room_id,
                                        std::string_view event_type, std::string_view state_key = {})
        -> database::PersistentEvent const*
    {
        auto const event_id = database::find_current_state_event_id(store, room_id, event_type, state_key);
        return event_id.has_value() ? find_event(store, *event_id) : nullptr;
    }

    // Calls `visit` with a stored event's top-level object, once it is paid for. The parsed event lives only that long.
    template <typename Visit>
    auto visit_stored_event(database::PersistentEvent const& stored, Visit const& visit) -> void
    {
        auto const parsed = canonicaljson::parse_lossless(stored.json);
        auto const* event = parsed.error == canonicaljson::ParseError::none
                                ? std::get_if<canonicaljson::Object>(&parsed.value.storage())
                                : nullptr;
        if (event != nullptr)
        {
            visit(*event);
        }
    }

    // One text of the room's state, through what earlier requests kept of it (ADR-0981).
    [[nodiscard]] auto read_room_text(database::PersistentStore const& store, PublicRoomSummaryCache& summaries,
                                      ReadBudget& budget, std::string_view room_id, PublicRoomField field)
        -> std::optional<std::string>
    {
        return budget.charge(summaries.cost_of(store, room_id, std::span{&field, 1U}))
                   ? summaries.read(store, room_id, field)
                   : std::nullopt;
    }

    // The user's membership as the room's current state says. The `memberships` table is not used for it: a row there
    // may be newer than the state (a federated leave or an invite recorded before its event, ADR-0149).
    [[nodiscard]] auto read_membership(database::PersistentStore const& store, ReadBudget& budget,
                                       std::string_view room_id, std::string_view user_id) -> std::optional<std::string>
    {
        auto const* const stored = find_state_event(store, room_id, "m.room.member", user_id);
        auto membership = std::optional<std::string>{};
        if (stored == nullptr || !budget.charge(parse_cost_of(stored->json)))
        {
            return membership;
        }
        visit_stored_event(*stored, [&membership](canonicaljson::Object const& event) {
            auto const* const content = object_member_as_object(event, "content");
            auto const* const text = content == nullptr ? nullptr : string_member(*content, "membership");
            if (text != nullptr)
            {
                membership = *text;
            }
        });
        return membership;
    }

    // ---- Room metadata --------------------------------------------------------

    [[nodiscard]] auto room_exists(database::PersistentStore const& store, std::string_view room_id) noexcept -> bool
    {
        for (auto const& room : store.rooms)
        {
            if (room.room_id == room_id)
            {
                return true;
            }
        }
        return false;
    }

    [[nodiscard]] auto joined_member_count(database::PersistentStore const& store, std::string_view room_id)
        -> std::int64_t
    {
        auto count = std::int64_t{0};
        database::for_each_room_membership_row(store, room_id, [&count](database::PersistentMembership const& row) {
            if (row.membership == "join")
            {
                ++count;
            }
        });
        return count;
    }

    // What decides who may see a room, and what it is: its create event, join rule and history visibility, each read
    // once for a request.
    struct RoomAccess final
    {
        std::string room_id{};
        std::optional<std::string> type{};
        std::optional<std::string> version{};
        std::optional<std::string> join_rule{};
        // Every room the join rule's `allow` list names, as the summary shows it.
        std::vector<std::string> allowed_room_ids{};
        // The named rooms a join is judged by: those of the first `max_restricted_join_conditions` entries (ADR-0185),
        // each once.
        std::vector<std::string> conditions{};
        bool world_readable{false};
    };

    [[nodiscard]] auto is_space(RoomAccess const& room) -> bool
    {
        return room.type == "m.space";
    }

    // A `public`, `knock` or `knock_restricted` join rule, or a `world_readable` history.
    [[nodiscard]] auto open_to_anyone(RoomAccess const& room) -> bool
    {
        return room.world_readable || room.join_rule == "public" || room.join_rule == "knock" ||
               room.join_rule == "knock_restricted";
    }

    [[nodiscard]] auto read_room_access(database::PersistentStore const& store, PublicRoomSummaryCache& summaries,
                                        ReadBudget& budget, std::string_view room_id) -> RoomAccess
    {
        auto const text = [&](PublicRoomField field) {
            return read_room_text(store, summaries, budget, room_id, field);
        };
        auto access = RoomAccess{};
        access.room_id = std::string{room_id};
        access.type = text(PublicRoomField::room_type);
        access.version = text(PublicRoomField::room_version);
        // Before the rule itself: the event that holds both is then parsed and charged once.
        if (budget.charge(summaries.cost_of_allow_list(store, room_id)))
        {
            auto allowed = summaries.read_allow_list(store, room_id);
            for (auto const& condition : allowed.room_ids | std::views::take(allowed.judged))
            {
                if (std::ranges::find(access.conditions, condition) == access.conditions.end())
                {
                    access.conditions.push_back(condition);
                }
            }
            access.allowed_room_ids = std::move(allowed.room_ids);
        }
        access.join_rule = text(PublicRoomField::join_rule);
        access.world_readable = text(PublicRoomField::history_visibility) == "world_readable";
        return access;
    }

    // ---- Visibility checks ----------------------------------------------------

    // Whether the asker is joined to a room a join rule names, by room, for one request: the same rooms are named by
    // many children. Dropped whenever the runtime lock may have been given back.
    using NamedRoomAnswers = std::unordered_map<std::string, bool>;

    // True when `joined_to` holds for one of the rooms. Each named room is read once for each `answers`. `joined_to`
    // returns nullopt when the budget cannot pay for the answer: the condition then counts as not met.
    template <typename JoinedTo>
    [[nodiscard]] auto joined_to_any(std::vector<std::string> const& room_ids, NamedRoomAnswers& answers,
                                     JoinedTo const& joined_to) -> bool
    {
        return std::ranges::any_of(room_ids, [&](std::string const& room_id) {
            if (auto const known = answers.find(room_id); known != answers.end())
            {
                return known->second;
            }
            auto const joined = joined_to(room_id);
            if (joined.has_value())
            {
                answers.emplace(room_id, *joined);
            }
            return joined.value_or(false);
        });
    }

    // Whether this m.room.member event says `join`, or nullopt when the budget cannot pay for it.
    [[nodiscard]] auto member_event_is_join(ReadBudget& budget, database::PersistentEvent const& stored)
        -> std::optional<bool>
    {
        if (!budget.charge_within(parse_cost_of(stored.json)))
        {
            return std::nullopt;
        }
        auto joined = false;
        visit_stored_event(stored, [&joined](canonicaljson::Object const& event) {
            auto const* content = object_member_as_object(event, "content");
            auto const* membership = content == nullptr ? nullptr : string_member(*content, "membership");
            joined = membership != nullptr && *membership == "join";
        });
        return joined;
    }

    // True when `user_id` is joined to at least one of `room_ids`, as this server's current state of
    // each of them says. A room this server holds no state for counts as not joined: a local user
    // can only be joined to a room the server holds.
    [[nodiscard]] auto user_joined_to_any(database::PersistentStore const& store, ReadBudget& budget,
                                          std::string_view user_id, std::vector<std::string> const& room_ids,
                                          NamedRoomAnswers& answers) -> bool
    {
        return joined_to_any(room_ids, answers, [&](std::string const& room_id) -> std::optional<bool> {
            auto const* stored = find_state_event(store, room_id, "m.room.member", user_id);
            return stored == nullptr ? std::optional{false} : member_event_is_join(budget, *stored);
        });
    }

    // Whether a user of `origin` is joined to the room by its current state, as
    // federation::origin_has_joined_user_in_room judges it, or nullopt when the budget ends before the answer is known.
    // The users the membership table calls joined are read first: a large server has many users who left.
    [[nodiscard]] auto origin_joined(database::PersistentStore const& store, ReadBudget& budget,
                                     std::string_view room_id, std::string_view origin) -> std::optional<bool>
    {
        if (origin.empty())
        {
            return false;
        }
        auto candidates = std::vector<std::pair<bool, database::PersistentEvent const*>>{};
        database::for_each_room_state_row(store, room_id, [&](database::PersistentStateEvent const& state) {
            if (state.event_type != "m.room.member" || auth::user_id_server_name(state.state_key) != origin)
            {
                return;
            }
            if (auto const* stored = find_event(store, state.event_id); stored != nullptr && stored->room_id == room_id)
            {
                auto const* row = database::find_membership_row(store, room_id, state.state_key);
                candidates.emplace_back(row != nullptr && row->membership == "join", stored);
            }
        });
        std::ranges::stable_partition(candidates, [](auto const& candidate) {
            return candidate.first;
        });
        for (auto const& [listed, stored] : candidates)
        {
            auto const joined = member_event_is_join(budget, *stored);
            if (joined != false)
            {
                return joined;
            }
        }
        return false;
    }

    // Spec (CS API, GET /hierarchy, 200 `rooms`): the server returns a room the user is joined to or
    // invited to, or that is `public`, `knock`/`knock_restricted`, or `world_readable`, or that is
    // `restricted` "provided the user meets one of the specified conditions": here, joined to one of
    // the rooms the join rule names.
    [[nodiscard]] auto can_view_room_client(database::PersistentStore const& store, ReadBudget& budget,
                                            std::string_view user_id, RoomAccess const& room,
                                            std::optional<std::string> const& membership, NamedRoomAnswers& answers)
        -> bool
    {
        return open_to_anyone(room) || (membership.has_value() && (*membership == "join" || *membership == "invite")) ||
               (room.join_rule == "restricted" && user_joined_to_any(store, budget, user_id, room.conditions, answers));
    }

    // can_view_room_client for a user whose membership is not known yet: it is read only when it decides.
    [[nodiscard]] auto can_view_room_client(database::PersistentStore const& store, ReadBudget& budget,
                                            std::string_view user_id, RoomAccess const& room, NamedRoomAnswers& answers)
        -> bool
    {
        return open_to_anyone(room) ||
               can_view_room_client(store, budget, user_id, room, read_membership(store, budget, room.room_id, user_id),
                                    answers);
    }

    // Spec (SS API, GET /hierarchy): "the space-room's children the requesting server could feasibly
    // peek/join". A restricted room is joinable by `origin` while a user of `origin` is joined to a
    // room its join rule names, which is what a resident server checks when it is asked to join one
    // (CS API, Restricted rooms).
    [[nodiscard]] auto can_view_room_federation(database::PersistentStore const& store, ReadBudget& budget,
                                                RoomAccess const& room, std::string_view origin,
                                                NamedRoomAnswers& answers) -> bool
    {
        // A server with a user already joined to the room is in it, so it can peek it whatever the
        // join rule says; listing such a room as inaccessible would hide it from that server's members.
        return open_to_anyone(room) || origin_joined(store, budget, room.room_id, origin) == true ||
               (room.join_rule == "restricted" &&
                joined_to_any(room.conditions, answers, [&](std::string const& named_room) {
                    return origin_joined(store, budget, named_room, origin);
                }));
    }

    // ---- Space child events ---------------------------------------------------

    [[nodiscard]] auto string_array_values(canonicaljson::Array const& array) -> std::vector<std::string>
    {
        auto result = std::vector<std::string>{};
        for (auto const& item : array)
        {
            if (auto const* str = std::get_if<std::string>(&item.storage()))
            {
                result.emplace_back(*str);
            }
        }
        return result;
    }

    // The servers of a `via` list to ask for a room, other than this one, in order, without repeats.
    constexpr auto max_remote_servers_per_room = std::size_t{3U};

    [[nodiscard]] auto candidate_servers(std::string_view our_server, std::vector<std::string> const& via)
        -> std::vector<std::string>
    {
        auto servers = std::vector<std::string>{};
        for (auto const& server : via)
        {
            if (servers.size() >= max_remote_servers_per_room)
            {
                break;
            }
            if (server == our_server || !federation::server_name_is_valid(server) ||
                std::ranges::find(servers, server) != servers.end())
            {
                continue;
            }
            servers.push_back(server);
        }
        return servers;
    }

    // One stored `m.space.child` event, read: what the walk needs of it, and its text for `children_state`.
    struct ChildLink final
    {
        std::string room_id{};
        std::vector<std::string> servers{};
        bool suggested{false};
        std::string stripped{};
    };

    // Reads one stored link that is already paid for. nullopt when it links nothing: a missing or empty `via` removes
    // the child from the space.
    [[nodiscard]] auto parse_child_link(std::string_view our_server, std::string_view child_room_id,
                                        database::PersistentEvent const& stored) -> std::optional<ChildLink>
    {
        auto link = std::optional<ChildLink>{};
        visit_stored_event(stored, [&](canonicaljson::Object const& event) {
            auto const* content_value = object_member(event, "content");
            auto const* content =
                content_value == nullptr ? nullptr : std::get_if<canonicaljson::Object>(&content_value->storage());
            auto const* via = content == nullptr ? nullptr : object_member_as_array(*content, "via");
            if (via == nullptr || via->empty())
            {
                return;
            }
            auto const* suggested = bool_member(*content, "suggested");
            auto const* timestamp = int_member(event, "origin_server_ts");
            auto const* sender = string_member(event, "sender");
            auto fields = JsonFields{};
            add_field(fields, "content", *content_value);
            if (fields.empty())
            {
                return;
            }
            add_field(fields, "origin_server_ts", json_int(timestamp == nullptr ? 0 : *timestamp));
            add_field(fields, "sender", json_str(sender == nullptr ? std::string_view{} : std::string_view{*sender}));
            add_field(fields, "state_key", json_str(child_room_id));
            add_field(fields, "type", json_str("m.space.child"));
            link = ChildLink{std::string{child_room_id}, candidate_servers(our_server, string_array_values(*via)),
                             suggested != nullptr && *suggested, json_object_text(fields)};
        });
        return link;
    }

    // A room ID worth asking another server about: the Room ID grammar's sigil and bounds (at most
    // 255 bytes, no NUL). Room IDs are opaque, so nothing more is checked.
    [[nodiscard]] auto room_id_is_askable(std::string_view room_id) noexcept -> bool
    {
        return room_id.size() >= 2U && room_id.size() <= 255U && room_id.front() == '!' &&
               room_id.find('\0') == std::string_view::npos;
    }

    // One m.space.child row of a space, not read yet. Held by value: the runtime lock may be given back meanwhile.
    struct LinkRow final
    {
        // Its place among the space's m.space.child rows, in the order of the state.
        std::size_t ordinal{0U};
        std::string room_id{};
        std::string event_id{};
    };

    struct LinkRows final
    {
        std::vector<LinkRow> rows{};
        // The place of the first link left out by the cap.
        std::optional<std::size_t> next{};
        // The state rows of the space, each looked at once. Charged at one byte each: a row costs less than a byte does
        // to parse, but a space can have any number of them.
        std::size_t examined{0U};
    };

    enum class LinkKeys : std::uint8_t
    {
        any,
        // Only links that can lead to a room.
        room_ids,
    };

    // The space's links from this place on, at most `max_hierarchy_links_per_chunk` of them.
    [[nodiscard]] auto link_rows(database::PersistentStore const& store, std::string_view space_id, std::size_t from,
                                 LinkKeys keys) -> LinkRows
    {
        auto found = LinkRows{};
        auto ordinal = std::size_t{0U};
        database::for_each_room_state_row(store, space_id, [&](database::PersistentStateEvent const& state) {
            ++found.examined;
            if (state.event_type != "m.space.child")
            {
                return;
            }
            auto const place = ordinal++;
            if (place < from || found.next.has_value() ||
                (keys == LinkKeys::room_ids && !room_id_is_askable(state.state_key)))
            {
                return;
            }
            if (found.rows.size() >= max_hierarchy_links_per_chunk)
            {
                found.next = place;
                return;
            }
            found.rows.push_back({place, state.state_key, state.event_id});
        });
        return found;
    }

    // ---- Room summary chunk ---------------------------------------------------

    // The fields of a room's summary, `children_state` apart. Incomplete when the budget ran out, which the caller
    // checks.
    [[nodiscard]] auto room_summary_fields(database::PersistentStore const& store, PublicRoomSummaryCache& summaries,
                                           ReadBudget& budget, RoomAccess const& room) -> JsonFields
    {
        auto fields = JsonFields{};
        auto const add_text = [&fields](std::string key, std::optional<std::string> const& text) {
            if (text.has_value())
            {
                add_field(fields, std::move(key), json_str(*text));
            }
        };
        auto const state_text = [&](PublicRoomField field) {
            return read_room_text(store, summaries, budget, room.room_id, field);
        };

        add_field(fields, "room_id", json_str(room.room_id));
        add_field(fields, "num_joined_members", json_int(joined_member_count(store, room.room_id)));
        add_field(fields, "guest_can_join", json_bool(state_text(PublicRoomField::guest_access) == "can_join"));
        add_field(fields, "world_readable", json_bool(room.world_readable));
        add_text("name", state_text(PublicRoomField::name));
        add_text("topic", state_text(PublicRoomField::topic));
        add_text("canonical_alias", state_text(PublicRoomField::canonical_alias));
        add_text("avatar_url", state_text(PublicRoomField::avatar_url));
        add_text("join_rule", room.join_rule);
        add_text("room_type", room.type);
        add_text("room_version", room.version);
        add_text("encryption", state_text(PublicRoomField::encryption));
        if (!room.allowed_room_ids.empty())
        {
            auto allowed = canonicaljson::Array{};
            for (auto const& id : room.allowed_room_ids)
            {
                allowed.push_back(json_str(id));
            }
            add_field(fields, "allowed_room_ids", json_arr(std::move(allowed)));
        }
        return fields;
    }

    // ---- Child rooms this server holds no state for ------------------------------
    //
    // Spec (CS API, Server behaviour): "In the case where the server does not have access to the
    // state of a child room, it can request the information over federation with the
    // GET /hierarchy API ... the local data should be used instead of the remote server's data."
    // Everything a remote server says is untrusted: only spec fields are copied, each with its
    // type checked, and the user is shown a room only if the summary itself says they may see it.

    // Bounds on one walk, so a space whose links name many unknown rooms, or a server that answers
    // with a very large body, cannot make one request do unbounded work.
    constexpr auto max_remote_requests_per_walk = std::size_t{16U};
    constexpr auto max_remote_links_per_room = std::size_t{1024U};
    constexpr auto max_remote_allowed_rooms = std::size_t{32U};
    // The largest answer asked for: some thousand links and their rooms. The outbound default, 16 MiB, is far more than
    // may be parsed with the runtime lock held.
    constexpr auto max_remote_answer_bytes = std::uint64_t{2U} * 1024U * 1024U;
    // The most JSON values in it, keys included. The smallest room or link takes some 11 bytes for each of its values,
    // so an answer with more than one in 8 is no list of rooms, and is refused before anything is made of it
    // (ADR-0981).
    constexpr auto max_remote_answer_values = std::size_t{max_remote_answer_bytes / 8U};

    // One link to follow from a space, stored here or described by another server.
    struct WalkLink final
    {
        // Its place among the links of the space.
        std::size_t ordinal{0U};
        std::string room_id{};
        // Empty once the link has been read: a remote link is, from the start.
        std::string event_id{};
        std::vector<std::string> servers{};
    };

    // A room as another server described it: the summary to show, and the links to follow. Text only, so that the
    // parsed answer is gone before the next one is asked for (ADR-0902).
    struct RemoteRoom final
    {
        std::string room_id{};
        JsonFields summary{};
        std::optional<std::string> join_rule{};
        std::vector<std::string> allowed_room_ids{};
        bool world_readable{false};
        std::vector<WalkLink> links{};
        bool is_space{false};
        // True when the answer carried the room's `children_state`, so the links are complete. A
        // federation `children` chunk need not carry it (the spec's chunk has none).
        bool has_links{false};
        // The server whose answer this is.
        std::string server{};
    };

    // `world_readable`, or a `public`, `knock` or `knock_restricted` join rule ("When not present, the room is assumed
    // to be `public`").
    [[nodiscard]] auto open_to_anyone(RemoteRoom const& room) -> bool
    {
        return room.world_readable || !room.join_rule.has_value() || room.join_rule == "public" ||
               room.join_rule == "knock" || room.join_rule == "knock_restricted";
    }

    // Who may see a room this server holds no state for, from the summary another server gave of it: its own
    // `world_readable`, `join_rule` and `allowed_room_ids`. Invites cannot apply: an invite to a local user would have
    // made the room one this server holds.
    [[nodiscard]] auto remote_room_visible_to(database::PersistentStore const& store, ReadBudget& budget,
                                              std::string_view user_id, RemoteRoom const& room,
                                              NamedRoomAnswers& answers) -> bool
    {
        return open_to_anyone(room) || (room.join_rule == "restricted" &&
                                        user_joined_to_any(store, budget, user_id, room.allowed_room_ids, answers));
    }

    struct RemoteAnswer final
    {
        RemoteRoom room{};
        std::vector<RemoteRoom> children{};
        std::vector<std::string> inaccessible{};
    };

    // Copies `key` from `in` to `out` when it is a string. False when it is present with another type.
    [[nodiscard]] auto copy_optional_string(canonicaljson::Object const& in, std::string_view key, JsonFields& out)
        -> bool
    {
        auto const* value = object_member(in, key);
        if (value == nullptr)
        {
            return true;
        }
        if (std::get_if<std::string>(&value->storage()) == nullptr)
        {
            return false;
        }
        add_field(out, std::string{key}, *value);
        return true;
    }

    // One `m.space.child` entry of a remote `children_state`, rebuilt from its spec fields only.
    [[nodiscard]] auto sanitise_remote_link(std::string_view our_server, canonicaljson::Value const& item)
        -> std::optional<ChildLink>
    {
        auto const* event = std::get_if<canonicaljson::Object>(&item.storage());
        if (event == nullptr)
        {
            return std::nullopt;
        }
        auto const* type = string_member(*event, "type");
        auto const* state_key = string_member(*event, "state_key");
        auto const* sender = string_member(*event, "sender");
        auto const* timestamp = int_member(*event, "origin_server_ts");
        auto const* content = object_member_as_object(*event, "content");
        if (type == nullptr || *type != "m.space.child" || state_key == nullptr || state_key->empty() ||
            sender == nullptr || timestamp == nullptr || content == nullptr)
        {
            return std::nullopt;
        }
        auto const* via = object_member_as_array(*content, "via");
        if (via == nullptr)
        {
            return std::nullopt;
        }
        auto const servers = string_array_values(*via);
        if (servers.empty())
        {
            // An empty `via` removes the child from the space.
            return std::nullopt;
        }
        auto via_values = canonicaljson::Array{};
        for (auto const& server : servers)
        {
            via_values.push_back(json_str(server));
        }
        auto const* suggested = bool_member(*content, "suggested");
        auto kept = JsonFields{};
        add_field(kept, "via", json_arr(std::move(via_values)));
        if (suggested != nullptr)
        {
            add_field(kept, "suggested", json_bool(*suggested));
        }
        if (auto const* order = string_member(*content, "order"))
        {
            add_field(kept, "order", json_str(*order));
        }
        auto fields = JsonFields{};
        fields.emplace("content", json_object_text(kept));
        add_field(fields, "origin_server_ts", json_int(*timestamp));
        add_field(fields, "sender", json_str(*sender));
        add_field(fields, "state_key", json_str(*state_key));
        add_field(fields, "type", json_str("m.space.child"));
        return ChildLink{*state_key, candidate_servers(our_server, servers), suggested != nullptr && *suggested,
                         json_object_text(fields)};
    }

    // A remote room chunk (the `room` or one entry of `children`), or nullopt when it is not one.
    [[nodiscard]] auto sanitise_remote_room(std::string_view our_server, canonicaljson::Value const& value,
                                            bool suggested_only) -> std::optional<RemoteRoom>
    {
        auto const* in = std::get_if<canonicaljson::Object>(&value.storage());
        if (in == nullptr)
        {
            return std::nullopt;
        }
        auto const* room_id = string_member(*in, "room_id");
        if (room_id == nullptr || room_id->empty())
        {
            return std::nullopt;
        }

        auto room = RemoteRoom{};
        room.room_id = *room_id;
        add_field(room.summary, "room_id", json_str(*room_id));
        auto const* joined = int_member(*in, "num_joined_members");
        add_field(room.summary, "num_joined_members", json_int(joined == nullptr || *joined < 0 ? 0 : *joined));
        for (auto const* flag : {"guest_can_join", "world_readable"})
        {
            auto const* member = object_member(*in, flag);
            if (member != nullptr && std::get_if<bool>(&member->storage()) == nullptr)
            {
                return std::nullopt;
            }
            auto const* value_bool = bool_member(*in, flag);
            add_field(room.summary, flag, json_bool(value_bool != nullptr && *value_bool));
        }
        for (auto const* key :
             {"name", "topic", "canonical_alias", "avatar_url", "join_rule", "room_type", "room_version", "encryption"})
        {
            if (!copy_optional_string(*in, key, room.summary))
            {
                return std::nullopt;
            }
        }
        auto const* readable = bool_member(*in, "world_readable");
        room.world_readable = readable != nullptr && *readable;
        if (auto const* rule = string_member(*in, "join_rule"))
        {
            room.join_rule = *rule;
        }
        if (auto const* allowed = object_member_as_array(*in, "allowed_room_ids"))
        {
            auto ids = canonicaljson::Array{};
            for (auto const& id : *allowed)
            {
                if (auto const* text = std::get_if<std::string>(&id.storage());
                    text != nullptr && ids.size() < max_remote_allowed_rooms)
                {
                    ids.push_back(json_str(*text));
                    room.allowed_room_ids.push_back(*text);
                }
            }
            if (!ids.empty())
            {
                add_field(room.summary, "allowed_room_ids", json_arr(std::move(ids)));
            }
        }

        auto const* type = string_member(*in, "room_type");
        room.is_space = type != nullptr && *type == "m.space";

        auto children_state = std::vector<std::string>{};
        if (room.is_space)
        {
            if (auto const* links = object_member_as_array(*in, "children_state"))
            {
                room.has_links = true;
                for (auto const& item : *links)
                {
                    if (room.links.size() >= max_remote_links_per_room)
                    {
                        break;
                    }
                    auto link = sanitise_remote_link(our_server, item);
                    if (!link.has_value() || (suggested_only && !link->suggested))
                    {
                        continue;
                    }
                    children_state.push_back(std::move(link->stripped));
                    room.links.push_back({room.links.size(), std::move(link->room_id), {}, std::move(link->servers)});
                }
            }
        }
        room.summary.insert_or_assign("children_state", json_array_text(children_state));
        return room;
    }

    // Spec (SS API, GET /hierarchy, 200): `room`, `children` and `inaccessible_children`. The answer
    // is accepted only for the room that was asked about.
    // NOLINTNEXTLINE(bugprone-easily-swappable-parameters): a server name, a document and a room ID.
    [[nodiscard]] auto parse_remote_answer(std::string_view our_server, std::string_view body,
                                           std::string_view requested_room_id, bool suggested_only)
        -> std::optional<RemoteAnswer>
    {
        auto const parsed = canonicaljson::parse_lossless(body, max_remote_answer_values);
        if (parsed.error != canonicaljson::ParseError::none)
        {
            return std::nullopt;
        }
        auto const* object = std::get_if<canonicaljson::Object>(&parsed.value.storage());
        if (object == nullptr)
        {
            return std::nullopt;
        }
        auto const* room_value = object_member(*object, "room");
        if (room_value == nullptr)
        {
            return std::nullopt;
        }
        auto room = sanitise_remote_room(our_server, *room_value, suggested_only);
        if (!room.has_value() || room->room_id != requested_room_id)
        {
            return std::nullopt;
        }

        auto answer = RemoteAnswer{};
        answer.room = std::move(*room);

        // Only a room the answered space itself links to is taken from `children`: another server
        // does not get to describe rooms nothing in the walk refers to.
        auto declared = std::unordered_set<std::string>{};
        for (auto const& link : answer.room.links)
        {
            declared.insert(link.room_id);
        }
        if (auto const* children = object_member_as_array(*object, "children"))
        {
            for (auto const& item : *children)
            {
                if (answer.children.size() >= max_remote_links_per_room)
                {
                    break;
                }
                auto child = sanitise_remote_room(our_server, item, suggested_only);
                if (child.has_value() && declared.contains(child->room_id))
                {
                    answer.children.push_back(std::move(*child));
                }
            }
        }
        if (auto const* inaccessible = object_member_as_array(*object, "inaccessible_children"))
        {
            for (auto const& item : *inaccessible)
            {
                if (auto const* text = std::get_if<std::string>(&item.storage());
                    text != nullptr && declared.contains(*text) &&
                    answer.inaccessible.size() < max_remote_links_per_room)
                {
                    answer.inaccessible.push_back(*text);
                }
            }
        }
        return answer;
    }

    enum class RemoteStatus : std::uint8_t
    {
        found,
        absent,
        // This server has no slot or no memory for it now: the request can be sent again.
        refused,
        // This request may not ask, or may not read the answer: the next page can.
        postponed,
    };

    struct RemoteLookup final
    {
        RemoteStatus status{RemoteStatus::absent};
        RemoteRoom room{};
    };

    // Asks other servers for the rooms of one hierarchy walk. The first request takes a slot in the
    // client-outbound budget, held until the walk ends, and starts the one deadline every request
    // draws from (ADR-0079); a refused slot refuses the walk. The runtime lock is released only around the network call
    // and the parse of its answer, neither of which touches runtime state.
    class RemoteHierarchy final
    {
    public:
        RemoteHierarchy(HomeserverRuntime& runtime, ReadBudget& budget, std::string client_key, bool suggested_only)
            : m_runtime{runtime}
            , m_budget{budget}
            , m_client_key{std::move(client_key)}
            , m_suggested_only{suggested_only}
        {
        }

        // The room, from an answer already read or, when `may_ask`, from the servers of `via`. A room is given out
        // once.
        [[nodiscard]] auto lookup(std::string const& room_id, std::vector<std::string> const& via,
                                  bool may_ask) -> RemoteLookup
        {
            if (m_inaccessible.contains(room_id))
            {
                return {};
            }
            if (auto known = m_known.extract(room_id); !known.empty())
            {
                return {RemoteStatus::found, std::move(known.mapped())};
            }
            for (auto const& server : candidate_servers(m_runtime.config.server().server_name, via))
            {
                if (!may_ask || m_requests >= max_remote_requests_per_walk)
                {
                    return {RemoteStatus::postponed, {}};
                }
                if (!m_deadline.has_value())
                {
                    auto taken = admit_client_outbound_proxy(m_runtime, m_client_key);
                    if (!taken.has_value())
                    {
                        return {RemoteStatus::refused, {}};
                    }
                    m_slot.emplace(std::move(*taken));
                    m_deadline.emplace(effective_client_outbound_deadline(
                        m_runtime, m_runtime.client_outbound_proxy_policy.directory_deadline_seconds));
                }
                auto const& deadline = *m_deadline;
                if (deadline.expired())
                {
                    return {RemoteStatus::postponed, {}};
                }
                ++m_requests;
                auto asked = ask(server, room_id, deadline);
                if (asked.no_memory)
                {
                    return {RemoteStatus::refused, {}};
                }
                if (asked.over_budget)
                {
                    return {RemoteStatus::postponed, {}};
                }
                if (asked.answer.has_value())
                {
                    return {RemoteStatus::found, keep(server, std::move(*asked.answer))};
                }
                if (deadline.expired())
                {
                    // The walk's time ended while this server was asked. That does not make the room absent, also when
                    // no other server is left to ask (ADR-0902).
                    return {RemoteStatus::postponed, {}};
                }
            }
            return {};
        }

    private:
        struct Asked final
        {
            std::optional<RemoteAnswer> answer{};
            // An answer came that the budget cannot pay for. It was not parsed.
            bool over_budget{false};
            // An answer came that this server has no memory to parse now (ADR-0910). It says nothing of the room.
            bool no_memory{false};
        };

        [[nodiscard]] auto ask(std::string const& server, std::string const& room_id,
                               OutboundDeadline const& deadline) -> Asked
        {
            wire_federation_callbacks(m_runtime);
            auto const our_server = std::string{m_runtime.config.server().server_name};
            auto const signing_key = ensure_runtime_server_signing_key(m_runtime);
            auto const key_id = signing_key.has_value() ? signing_key->key_id : std::string{};
            // Copied while the runtime lock is held, moved into the call: it signs after the lock is released.
            auto secret = core::SecretBuffer{m_runtime.database.signing_secret_key.bytes()};
            auto target =
                std::string{"/_matrix/federation/v1/hierarchy/"} + core::percent_encode_path_component(room_id);
            if (m_suggested_only)
            {
                target += "?suggested_only=true";
            }
            auto const transaction = federation::make_outbound_transaction(server, "GET", target, our_server, {});
            auto const remaining = deadline.remaining_seconds();
            auto const bounds = BoundedOutboundLimits{
                OutboundDeadline{remaining},
                std::chrono::seconds{m_runtime.client_outbound_proxy_policy.worker_margin_seconds}};
            return std::invoke([&]() -> Asked {
                auto const released = RuntimeLockRelease{};
                auto const call = perform_outbound_call(m_runtime, OutboundAnswerTrust::unverified, room_id,
                                                        transaction, key_id, std::move(secret), "space_hierarchy.fetch",
                                                        remaining, max_remote_answer_bytes, bounds);
                if (!call.ok)
                {
                    return {};
                }
                // Its bytes only: it is parsed without the runtime lock, and the budget of values is for what holds it.
                // The parse refuses more than max_remote_answer_values.
                if (!m_budget.charge_answer({call.body.size(), 0U}))
                {
                    return {std::nullopt, true, false};
                }
                auto const refusals_before = core::ParseMemoryGate::refusals_on_this_thread();
                auto answer = parse_remote_answer(our_server, call.body, room_id, m_suggested_only);
                auto const no_memory =
                    !answer.has_value() && core::ParseMemoryGate::refusals_on_this_thread() != refusals_before;
                return {std::move(answer), false, no_memory};
            });
        }

        // Keeps what the answer says of the room's children, and gives back the room.
        [[nodiscard]] auto keep(std::string const& server, RemoteAnswer answer) -> RemoteRoom
        {
            for (auto& child : answer.children)
            {
                // A child space whose answer carried no `children_state` is asked for itself when the
                // walk reaches it; a room already known is not replaced.
                if (child.room_id == answer.room.room_id || (child.is_space && !child.has_links))
                {
                    continue;
                }
                child.server = server;
                auto child_id = child.room_id;
                m_known.emplace(std::move(child_id), std::move(child));
            }
            for (auto& id : answer.inaccessible)
            {
                m_inaccessible.insert(std::move(id));
            }
            answer.room.server = server;
            return std::move(answer.room);
        }

        HomeserverRuntime& m_runtime;
        ReadBudget& m_budget;
        std::string m_client_key;
        bool m_suggested_only;
        std::optional<http::InFlightBudget::Slot> m_slot{};
        std::optional<OutboundDeadline> m_deadline{};
        std::size_t m_requests{0U};
        std::map<std::string, RemoteRoom, std::less<>> m_known{};
        std::unordered_set<std::string> m_inaccessible{};
    };

    // ---- Pagination token -----------------------------------------------------

    // The child spaces a token remembers, so that a later page does not go into one again. A tree with more of them
    // may list a space twice, which the spec allows; its links to its own parents are never followed.
    constexpr auto max_remembered_spaces = std::size_t{128U};
    constexpr auto space_digest_bytes = std::size_t{8U};
    // The longest token given out, as a client sends it back. The request line may have 8,192 bytes
    // (http::RequestLimits), of which the longest room ID, percent-encoded, and the other parameters take some 1,000.
    constexpr auto max_token_bytes = std::size_t{7000U};

    // A room or space on the way of the walk, as the token names it.
    struct Place final
    {
        std::string room_id{};
        // The servers to ask for it when this server holds no state for it, at most `max_remote_servers_per_room`.
        std::vector<std::string> servers{};
        // The place of a link among the links of this space. A number, not a room: the link there may not have been
        // read, so nothing says yet that the user may be told where it leads.
        std::optional<std::size_t> link{};
    };

    // Where the next page goes on (ADR-0902). It names a place in the tree, not a count of rooms, so that a page
    // neither reads the rooms of the pages before it again nor asks other servers for the spaces above it. The client
    // can write any token it likes: every room it names is judged for the user, and the servers of a place are no more
    // than the `via` any user may send with GET /room_summary.
    struct PaginationToken final
    {
        std::string room_id{};
        std::size_t max_depth{0U};
        bool suggested_only{false};
        // The spaces from the root down whose links are being followed, each with its next link, or none when no link
        // is left.
        std::vector<Place> stack{};
        // The room to look at first, which the innermost of these spaces links to: the root on page one. With a link,
        // the room is listed and its `children_state` goes on from there.
        std::optional<Place> at{};
        // Rooms looked at on all pages so far (ADR-0345).
        std::size_t visits{0U};
        // The digests of the spaces listed so far, one after another.
        std::string spaces{};
    };

    [[nodiscard]] auto place_value(Place const& place) -> canonicaljson::Value
    {
        auto via = canonicaljson::Array{};
        for (auto const& server : place.servers)
        {
            via.push_back(json_str(server));
        }
        auto object = canonicaljson::Object{};
        object.push_back(json_member("room_id", json_str(place.room_id)));
        object.push_back(json_member("via", json_arr(std::move(via))));
        if (place.link.has_value())
        {
            object.push_back(json_member("link", json_int(static_cast<std::int64_t>(*place.link))));
        }
        return json_obj(std::move(object));
    }

    [[nodiscard]] auto place_from_value(canonicaljson::Value const& value) -> std::optional<Place>
    {
        auto const* object = std::get_if<canonicaljson::Object>(&value.storage());
        if (object == nullptr)
        {
            return std::nullopt;
        }
        auto const* room_id = string_member(*object, "room_id");
        auto const* via = object_member_as_array(*object, "via");
        auto const* link = object_member(*object, "link");
        auto const* ordinal = int_member(*object, "link");
        if (room_id == nullptr || !room_id_is_askable(*room_id) || via == nullptr ||
            via->size() > max_remote_servers_per_room || (link != nullptr && (ordinal == nullptr || *ordinal < 0)))
        {
            return std::nullopt;
        }
        return Place{*room_id, string_array_values(*via),
                     ordinal == nullptr ? std::nullopt : std::optional{static_cast<std::size_t>(*ordinal)}};
    }

    [[nodiscard]] auto encode_pagination_token(PaginationToken const& token) -> std::string
    {
        auto object = canonicaljson::Object{};
        object.push_back(json_member("room_id", json_str(token.room_id)));
        object.push_back(json_member("max_depth", json_int(static_cast<std::int64_t>(token.max_depth))));
        object.push_back(json_member("suggested_only", json_bool(token.suggested_only)));
        auto stack = canonicaljson::Array{};
        for (auto const& place : token.stack)
        {
            stack.push_back(place_value(place));
        }
        object.push_back(json_member("stack", json_arr(std::move(stack))));
        if (token.at.has_value())
        {
            object.push_back(json_member("at", place_value(*token.at)));
        }
        object.push_back(json_member("visits", json_int(static_cast<std::int64_t>(token.visits))));
        object.push_back(json_member("spaces", json_str(base64url_encode(token.spaces))));
        auto const serialized = canonicaljson::serialize_canonical(json_obj(std::move(object)));
        if (serialized.error != canonicaljson::CanonicalJsonError::none)
        {
            return {};
        }
        return base64url_encode(serialized.output);
    }

    // The token in at most `max_token_bytes`. Other servers choose the room IDs and server names in it, so it gives up
    // what is needed least until it fits: the digests, oldest first; all servers of a place but the first; and in the
    // end the innermost place, whose rooms are then not listed. Paging still ends: without a digest a space can be
    // listed again, but the count of rooms goes on, and to leave a space is to go on after it.
    [[nodiscard]] auto encode_bounded_token(PaginationToken token) -> std::string
    {
        while (true)
        {
            auto encoded = encode_pagination_token(token);
            // A client percent-encodes the padding.
            auto const sent = encoded.size() + 2U * static_cast<std::size_t>(std::ranges::count(encoded, '='));
            if (sent <= max_token_bytes)
            {
                return encoded;
            }
            auto const several_servers = [](Place const& place) {
                return place.servers.size() > 1U;
            };
            if (!token.spaces.empty())
            {
                // Base64 twice makes 14 bytes of each digest.
                auto const surplus = ((sent - max_token_bytes) / 14U + 1U) * space_digest_bytes;
                token.spaces.erase(0U, surplus);
            }
            else if (std::ranges::any_of(token.stack, several_servers) ||
                     (token.at.has_value() && several_servers(*token.at)))
            {
                for (auto& place : token.stack)
                {
                    place.servers.resize(std::min(place.servers.size(), std::size_t{1U}));
                }
                if (token.at.has_value())
                {
                    token.at->servers.resize(std::min(token.at->servers.size(), std::size_t{1U}));
                }
            }
            else if (token.at.has_value() && !token.stack.empty())
            {
                token.at.reset();
            }
            else if (token.stack.size() > 1U)
            {
                token.stack.pop_back();
            }
            else
            {
                return {}; // only the root is left, and its ID is at most 255 bytes: not reached
            }
        }
    }

    [[nodiscard]] auto decode_pagination_token(std::string_view encoded) -> std::optional<PaginationToken>
    {
        auto const decoded = base64url_decode(encoded);
        if (decoded.empty())
        {
            return std::nullopt;
        }
        auto const parsed = canonicaljson::parse_lossless(decoded);
        if (parsed.error != canonicaljson::ParseError::none)
        {
            return std::nullopt;
        }
        auto const* object = std::get_if<canonicaljson::Object>(&parsed.value.storage());
        if (object == nullptr)
        {
            return std::nullopt;
        }
        auto const* room_id = string_member(*object, "room_id");
        auto const* max_depth = int_member(*object, "max_depth");
        auto const* suggested_only = bool_member(*object, "suggested_only");
        auto const* stack = object_member_as_array(*object, "stack");
        auto const* at = object_member(*object, "at");
        auto const* visits = int_member(*object, "visits");
        auto const* spaces = string_member(*object, "spaces");
        if (room_id == nullptr || max_depth == nullptr || suggested_only == nullptr || stack == nullptr ||
            visits == nullptr || spaces == nullptr || *max_depth < 0 || *visits < 0 ||
            stack->size() > static_cast<std::size_t>(*max_depth))
        {
            return std::nullopt;
        }
        auto token = PaginationToken{};
        token.room_id = *room_id;
        token.max_depth = static_cast<std::size_t>(*max_depth);
        token.suggested_only = *suggested_only;
        token.visits = static_cast<std::size_t>(*visits);
        token.spaces = base64url_decode(*spaces);
        for (auto const& item : *stack)
        {
            auto place = place_from_value(item);
            if (!place.has_value())
            {
                return std::nullopt;
            }
            token.stack.push_back(std::move(*place));
        }
        if (at != nullptr)
        {
            token.at = place_from_value(*at);
        }
        // The walk starts at the root, or goes on below it.
        auto const* top = !token.stack.empty() ? &token.stack.front() : (token.at.has_value() ? &*token.at : nullptr);
        if ((at != nullptr && !token.at.has_value()) || top == nullptr || top->room_id != token.room_id ||
            token.spaces.size() % space_digest_bytes != 0U ||
            token.spaces.size() > max_remembered_spaces * space_digest_bytes)
        {
            return std::nullopt;
        }
        return token;
    }

    // ---- Depth-first walk for a local user --------------------------------------

    enum class WalkStep : std::uint8_t
    {
        advanced,
        // The page ends at `position()`.
        closed,
        forbidden,
        refused,
    };

    // A space on the way from the root to the current room, whose links are being followed.
    struct WalkFrame final
    {
        std::string room_id{};
        std::vector<std::string> servers{};
        // The links read from the state or from another server, and the next of them.
        std::vector<WalkLink> links{};
        std::size_t next{0U};
        // The place of the first link after `links`, when there are more.
        std::optional<std::size_t> rest{};
        // `links` still has to be read, from `rest` on.
        bool unread{false};
        // The user may see this space, and it is one. False for what only the token says, until it is judged.
        bool judged{false};
    };

    // Builds one page of the tree. The walk stops at the end of the page, when it has looked at
    // `max_hierarchy_walk_visits` rooms on all pages (ADR-0345), or when this request may read or ask no more.
    //
    // Paging always comes to an end. The first step of a page is never left for the next page: it may overdraw the
    // budget once, and what still cannot be read is left out. Every later step starts at a place further on in the tree
    // than the one the page came with, so a page that ends there has made progress.
    class HierarchyWalk final
    {
    public:
        enum class Outcome : std::uint8_t
        {
            // A page was built; `next()` says where the following one starts, if there is one.
            page,
            // The user may not see the space itself.
            forbidden,
            // The client-outbound budget refused a request the walk needed (ADR-0079).
            refused,
        };

        HierarchyWalk(HomeserverRuntime& runtime, std::string_view user_id, std::string client_key,
                      PaginationToken from, std::size_t limit)
            : m_store{runtime.database.persistent_store}
            , m_summaries{runtime.public_room_summaries}
            , m_our_server{runtime.config.server().server_name}
            , m_user_id{user_id}
            , m_token{std::move(from)}
            , m_limit{limit}
            , m_remote{runtime, m_budget, std::move(client_key), m_token.suggested_only}
        {
        }

        HierarchyWalk(HierarchyWalk const&) = delete;
        auto operator=(HierarchyWalk const&) -> HierarchyWalk& = delete;
        HierarchyWalk(HierarchyWalk&&) = delete;
        auto operator=(HierarchyWalk&&) -> HierarchyWalk& = delete;
        ~HierarchyWalk() noexcept = default;

        [[nodiscard]] auto run() -> Outcome
        {
            if (!resume())
            {
                return Outcome::forbidden;
            }
            while (m_token.visits < max_hierarchy_walk_visits && (m_at.has_value() || !m_stack.empty()))
            {
                switch (m_at.has_value() ? look_at(*m_at) : next_link())
                {
                case WalkStep::advanced:
                    break;
                case WalkStep::closed:
                    m_next = position();
                    return Outcome::page;
                case WalkStep::forbidden:
                    return Outcome::forbidden;
                case WalkStep::refused:
                    return Outcome::refused;
                }
            }
            return Outcome::page;
        }

        // The rooms of the page, as JSON text.
        [[nodiscard]] auto rooms() const noexcept -> std::vector<std::string> const&
        {
            return m_rooms;
        }

        [[nodiscard]] auto next() const noexcept -> std::optional<PaginationToken> const&
        {
            return m_next;
        }

        [[nodiscard]] auto rooms_visited() const noexcept -> std::size_t
        {
            return m_rooms_visited;
        }

        [[nodiscard]] auto state_bytes_read() const noexcept -> std::size_t
        {
            return m_budget.bytes_read();
        }

    private:
        // Takes up the place the token names. False when the user may not see the root.
        [[nodiscard]] auto resume() -> bool
        {
            m_at = std::exchange(m_token.at, std::nullopt);
            for (auto& place : std::exchange(m_token.stack, {}))
            {
                m_visited.insert(place.room_id);
                m_stack.push_back({std::move(place.room_id),
                                   std::move(place.servers),
                                   {},
                                   0U,
                                   place.link,
                                   place.link.has_value(),
                                   false});
            }
            if (m_stack.empty())
            {
                return true; // the root is the room to look at
            }
            auto const root = read_room_access(m_store, m_summaries, m_budget, m_token.room_id);
            if (!can_view_room_client(m_store, m_budget, m_user_id, root, m_answers))
            {
                return false;
            }
            m_stack.front().judged = is_space(root);
            return true;
        }

        // The place the walk stands at, as the next page's token.
        [[nodiscard]] auto position() const -> PaginationToken
        {
            auto token = m_token;
            token.at = m_at;
            for (auto const& frame : m_stack)
            {
                token.stack.push_back(
                    {frame.room_id, frame.servers,
                     frame.next < frame.links.size() ? std::optional{frame.links[frame.next].ordinal} : frame.rest});
            }
            return token;
        }

        // The walk stands at a later place than the page came with.
        auto went_on() noexcept -> void
        {
            m_first_step = false;
            m_budget.require_payment();
        }

        // A read was refused that the next page can make.
        [[nodiscard]] auto out_of_budget() const noexcept -> bool
        {
            return !m_first_step && m_budget.exhausted();
        }

        // Takes the next link of the innermost space, or leaves that space when it has no more.
        [[nodiscard]] auto next_link() -> WalkStep
        {
            auto& frame = m_stack.back();
            if (frame.unread)
            {
                return load_links(frame);
            }
            if (frame.next == frame.links.size())
            {
                if (frame.rest.has_value())
                {
                    // One look at the rows of a space for a request is enough: the next page takes the links after
                    // these.
                    return WalkStep::closed;
                }
                m_stack.pop_back();
                went_on();
                return WalkStep::advanced;
            }
            auto& link = frame.links[frame.next];
            auto place = std::optional<Place>{};
            if (!seen(link.room_id) && room_id_is_askable(link.room_id))
            {
                if (link.event_id.empty())
                {
                    place = Place{link.room_id, std::move(link.servers)};
                }
                else if (auto const* stored = find_event(m_store, link.event_id); stored != nullptr)
                {
                    if (m_budget.charge(parse_cost_of(stored->json)))
                    {
                        if (auto read = parse_child_link(m_our_server, link.room_id, *stored);
                            read.has_value() && wanted(*read))
                        {
                            place = Place{link.room_id, std::move(read->servers)};
                        }
                    }
                    else if (!m_first_step)
                    {
                        return WalkStep::closed;
                    }
                }
            }
            ++frame.next;
            m_at = std::move(place);
            went_on();
            return WalkStep::advanced;
        }

        // Reads the links of a space the token named, once the user is known to see it. A room that is not a space has
        // none.
        [[nodiscard]] auto load_links(WalkFrame& frame) -> WalkStep
        {
            auto const from = frame.rest.value_or(0U);
            auto links = std::vector<WalkLink>{};
            auto rest = std::optional<std::size_t>{};
            if (room_exists(m_store, frame.room_id))
            {
                if (!frame.judged)
                {
                    auto const room = read_room_access(m_store, m_summaries, m_budget, frame.room_id);
                    frame.judged =
                        is_space(room) && can_view_room_client(m_store, m_budget, m_user_id, room, m_answers);
                }
                auto rows = frame.judged ? link_rows(m_store, frame.room_id, from, LinkKeys::room_ids) : LinkRows{};
                std::ignore = m_budget.charge({rows.examined, 0U});
                if (out_of_budget())
                {
                    return WalkStep::closed;
                }
                for (auto& row : rows.rows)
                {
                    links.push_back({row.ordinal, std::move(row.room_id), std::move(row.event_id), {}});
                }
                rest = rows.next;
            }
            else
            {
                auto found = ask_remote(frame.room_id, frame.servers);
                if (auto const ended = remote_step(found); ended.has_value())
                {
                    return *ended;
                }
                links = std::move(found.room.links);
                std::erase_if(links, [from](WalkLink const& link) {
                    return link.ordinal < from;
                });
            }
            frame.links = std::move(links);
            frame.next = 0U;
            frame.rest = rest;
            frame.unread = false;
            return WalkStep::advanced;
        }

        // A remote room, absent when its own summary says the user may not see it. A full page asks for nothing more.
        [[nodiscard]] auto ask_remote(std::string const& room_id, std::vector<std::string> const& servers)
            -> RemoteLookup
        {
            auto found = m_remote.lookup(room_id, servers, m_rooms.size() < m_limit);
            m_answers.clear(); // the lookup may have given the runtime lock back
            if (found.status == RemoteStatus::found &&
                !remote_room_visible_to(m_store, m_budget, m_user_id, found.room, m_answers))
            {
                if (!out_of_budget())
                {
                    return {};
                }
                found.status = RemoteStatus::postponed;
            }
            if (found.status == RemoteStatus::postponed && m_first_step)
            {
                return {}; // a page of its own could not read it either
            }
            return found;
        }

        // How a lookup ends the page, if it does.
        [[nodiscard]] static auto remote_step(RemoteLookup const& found) noexcept -> std::optional<WalkStep>
        {
            switch (found.status)
            {
            case RemoteStatus::refused:
                return WalkStep::refused;
            case RemoteStatus::postponed:
                return WalkStep::closed;
            case RemoteStatus::found:
            case RemoteStatus::absent:
                break;
            }
            return std::nullopt;
        }

        // Lists one room, when the user may see it, and goes into it when it is a space.
        [[nodiscard]] auto look_at(Place& place) -> WalkStep
        {
            ++m_rooms_visited;
            // Local state decides, never a remote answer about the same room.
            return room_exists(m_store, place.room_id) ? look_at_local(place) : look_at_remote(place);
        }

        [[nodiscard]] auto look_at_local(Place& place) -> WalkStep
        {
            auto const room = read_room_access(m_store, m_summaries, m_budget, place.room_id);
            auto const visible = can_view_room_client(m_store, m_budget, m_user_id, room, m_answers);
            if (out_of_budget())
            {
                return WalkStep::closed;
            }
            if (!visible)
            {
                return m_stack.empty() ? WalkStep::forbidden : done(std::nullopt);
            }
            if (m_rooms.size() >= m_limit)
            {
                return WalkStep::closed;
            }
            auto fields = room_summary_fields(m_store, m_summaries, m_budget, room);
            auto const goes_on = place.link.has_value();
            auto const rows =
                is_space(room) ? link_rows(m_store, place.room_id, place.link.value_or(0U), LinkKeys::any) : LinkRows{};
            std::ignore = m_budget.charge({rows.examined, 0U});
            if (out_of_budget())
            {
                return WalkStep::closed;
            }

            auto frame = WalkFrame{room.room_id};
            frame.judged = true;
            auto children_state = std::vector<std::string>{};
            auto cut_at = rows.next;
            for (auto const& row : rows.rows)
            {
                auto const* stored = find_event(m_store, row.event_id);
                if (stored == nullptr)
                {
                    continue;
                }
                // The first link of a list that goes on is never left for the next page again, so the list ends.
                auto const first = goes_on && &row == &rows.rows.front();
                auto const cost = parse_cost_of(stored->json);
                if (!(first ? m_budget.charge(cost) : m_budget.charge_within(cost)))
                {
                    if (first)
                    {
                        continue;
                    }
                    cut_at = row.ordinal;
                    break;
                }
                if (auto link = parse_child_link(m_our_server, row.room_id, *stored); link.has_value() && wanted(*link))
                {
                    children_state.push_back(std::move(link->stripped));
                    frame.links.push_back({row.ordinal, std::move(link->room_id), {}, std::move(link->servers)});
                }
            }
            if (cut_at.has_value() && !m_first_step)
            {
                // The room gets a page of its own: only a list that does not fit one page is given in parts.
                return WalkStep::closed;
            }
            if (!goes_on || !children_state.empty())
            {
                fields.insert_or_assign("children_state", json_array_text(children_state));
                m_rooms.push_back(json_object_text(fields));
            }
            if (cut_at.has_value())
            {
                place.link = cut_at;
                return WalkStep::closed;
            }
            if (goes_on)
            {
                // The list came over several pages: its links are followed from the first.
                frame.links.clear();
                frame.rest = 0U;
                frame.unread = true;
            }
            return done(is_space(room) ? std::optional{std::move(frame)} : std::nullopt);
        }

        [[nodiscard]] auto look_at_remote(Place& place) -> WalkStep
        {
            auto found = ask_remote(place.room_id, place.servers);
            if (!found.room.server.empty())
            {
                // A later page asks the server first that described the room now: it may be known only from the answer
                // about its parent, while no server of the link's `via` answers.
                auto servers = std::vector<std::string>{found.room.server};
                servers.insert(servers.end(), place.servers.begin(), place.servers.end());
                place.servers = candidate_servers(m_our_server, servers);
            }
            if (auto const ended = remote_step(found); ended.has_value())
            {
                return *ended;
            }
            if (found.status != RemoteStatus::found)
            {
                return done(std::nullopt);
            }
            if (m_rooms.size() >= m_limit)
            {
                return WalkStep::closed;
            }
            m_rooms.push_back(json_object_text(found.room.summary));
            if (!found.room.is_space)
            {
                return done(std::nullopt);
            }
            auto frame = WalkFrame{place.room_id, place.servers, std::move(found.room.links)};
            frame.judged = true;
            return done(std::move(frame));
        }

        // The room is finished, listed or not. `space` holds the links of a room that was listed and is a space: they
        // are followed next, unless it is as deep as the request goes. The innermost space on the stack is its parent,
        // so the size of the stack is its depth.
        [[nodiscard]] auto done(std::optional<WalkFrame> space) -> WalkStep
        {
            if (auto const at = std::exchange(m_at, std::nullopt); at.has_value())
            {
                m_visited.insert(at->room_id);
            }
            ++m_token.visits;
            if (space.has_value())
            {
                remember_space(space->room_id);
                if (m_stack.size() < m_token.max_depth && (space->unread || !space->links.empty()))
                {
                    m_stack.push_back(std::move(*space));
                }
            }
            went_on();
            return WalkStep::advanced;
        }

        [[nodiscard]] auto wanted(ChildLink const& link) const noexcept -> bool
        {
            return link.suggested || !m_token.suggested_only;
        }

        [[nodiscard]] static auto space_digest(std::string const& room_id) -> std::string
        {
            auto const pieces = std::array{std::string_view{room_id}};
            auto const digest = crypto::generic_hash_bytes(pieces).value_or(std::vector<std::uint8_t>{});
            return {digest.begin(), std::ranges::next(digest.begin(), space_digest_bytes, digest.end())};
        }

        auto remember_space(std::string const& room_id) -> void
        {
            if (m_token.spaces.size() < max_remembered_spaces * space_digest_bytes && !remembered(room_id))
            {
                m_token.spaces += space_digest(room_id);
            }
        }

        [[nodiscard]] auto remembered(std::string const& room_id) const -> bool
        {
            auto const digest = m_token.spaces.empty() ? std::string{} : space_digest(room_id);
            for (auto at = std::size_t{0U}; at < m_token.spaces.size(); at += space_digest_bytes)
            {
                if (std::string_view{m_token.spaces}.substr(at, space_digest_bytes) == digest)
                {
                    return true;
                }
            }
            return false;
        }

        [[nodiscard]] auto seen(std::string const& room_id) const -> bool
        {
            return m_visited.contains(room_id) || remembered(room_id);
        }

        database::PersistentStore const& m_store;
        PublicRoomSummaryCache& m_summaries;
        std::string m_our_server;
        std::string m_user_id;
        // The token this page came with. `at` and `stack` are taken out of it while the walk goes on.
        PaginationToken m_token;
        std::size_t m_limit;
        ReadBudget m_budget{};
        RemoteHierarchy m_remote;
        NamedRoomAnswers m_answers{};
        std::unordered_set<std::string> m_visited{};
        // The walk still stands where the page came in.
        bool m_first_step{true};
        // The room to look at now; without one the innermost space on the stack gives the next.
        std::optional<Place> m_at{};
        std::vector<WalkFrame> m_stack{};
        std::vector<std::string> m_rooms{};
        std::optional<PaginationToken> m_next{};
        std::size_t m_rooms_visited{0U};
    };

    [[nodiscard]] auto matrix_error(std::string_view errcode, std::string_view message) -> std::string
    {
        auto object = canonicaljson::Object{};
        object.push_back(json_member("errcode", json_str(errcode)));
        object.push_back(json_member("error", json_str(message)));
        auto const serialized = canonicaljson::serialize_canonical(json_obj(std::move(object)));
        return serialized.error == canonicaljson::CanonicalJsonError::none ? serialized.output : std::string{};
    }

    // ---- Room summary for a room this server holds no state for ---------------------

    // Without a token the answer must not tell a private room from one that does not exist.
    [[nodiscard]] auto summary_refusal(bool authenticated) -> SpaceHierarchyResult
    {
        if (authenticated)
        {
            return {404U, matrix_error("M_NOT_FOUND", "The room could not be found.")};
        }
        return {401U, matrix_error("M_MISSING_TOKEN", "Missing access token")};
    }

    // `GET /room_summary` for a room not held locally: ask the `via` servers (at most 3, never this
    // server) for the room's hierarchy chunk, under one slot and one deadline (ADR-0079). The answer is
    // untrusted: only spec fields are copied, it must be for the requested room, and it is shown only
    // when the caller may see the room by the answer's own `join_rule` / `world_readable` /
    // `allowed_room_ids`. Nothing else the remote server sent is kept.
    [[nodiscard]] auto remote_room_summary(HomeserverRuntime& runtime, std::string_view user_id,
                                           std::string const& room_id, std::vector<std::string> const& via,
                                           std::string const& client_key) -> SpaceHierarchyResult
    {
        auto const authenticated = !user_id.empty();
        auto budget = ReadBudget{};
        auto remote = RemoteHierarchy{runtime, budget, client_key, false};
        auto found = remote.lookup(room_id, via, true);
        if (found.status == RemoteStatus::refused)
        {
            auto refusal = SpaceHierarchyResult{
                429U, matrix_error("M_LIMIT_EXCEEDED", "too many concurrent remote lookups, retry shortly")};
            refusal.retry_after_ms = runtime.client_outbound_proxy_policy.retry_after_ms;
            return refusal;
        }
        // The runtime lock is held again here.
        auto const& store = runtime.database.persistent_store;
        auto answers = NamedRoomAnswers{};
        if (found.status != RemoteStatus::found ||
            !(authenticated ? remote_room_visible_to(store, budget, user_id, found.room, answers)
                            : open_to_anyone(found.room)))
        {
            return summary_refusal(authenticated);
        }
        // RoomSummary has no `children_state`; `membership` is for a room the caller is joined to, which a
        // room this server holds no state for is not.
        found.room.summary.erase("children_state");
        auto answer = SpaceHierarchyResult{200U, json_object_text(found.room.summary)};
        answer.state_bytes_read = budget.bytes_read();
        return answer;
    }

    // ---- The links of a peer's answer -------------------------------------------

    struct SpaceLinks final
    {
        std::vector<ChildLink> links{};
        // False when the budget did not pay for every link.
        bool complete{true};
    };

    // The space's links for an answer that has no second page. The smallest events are read first, so that a few large
    // ones cannot push the ordinary ones out; the order given back is the one of the state.
    [[nodiscard]] auto read_links_smallest_first(database::PersistentStore const& store, ReadBudget& budget,
                                                 std::string_view our_server, std::string_view space_id,
                                                 bool suggested_only) -> SpaceLinks
    {
        struct Row final
        {
            std::size_t position;
            std::string_view child;
            database::PersistentEvent const* stored;
        };
        auto rows = std::vector<Row>{};
        auto examined = std::size_t{0U};
        database::for_each_room_state_row(store, space_id, [&](database::PersistentStateEvent const& state) {
            ++examined;
            auto const* stored = state.event_type == "m.space.child" ? find_event(store, state.event_id) : nullptr;
            if (stored != nullptr)
            {
                rows.push_back({rows.size(), state.state_key, stored});
            }
        });
        std::ranges::sort(rows, {}, [](Row const& row) {
            return std::pair{row.stored->json.size(), row.position};
        });

        auto links = SpaceLinks{};
        if (!budget.charge({examined, 0U})) // as in link_rows
        {
            links.complete = false;
            return links;
        }
        auto read = std::map<std::size_t, ChildLink>{};
        for (auto const& row : rows)
        {
            if (!budget.charge(parse_cost_of(row.stored->json)))
            {
                links.complete = false;
                break;
            }
            if (auto link = parse_child_link(our_server, row.child, *row.stored);
                link.has_value() && (link->suggested || !suggested_only))
            {
                read.emplace(row.position, std::move(*link));
            }
        }
        for (auto& [position, link] : read)
        {
            links.links.push_back(std::move(link));
        }
        return links;
    }

    [[nodiscard]] auto children_state_text(SpaceLinks const& links) -> std::string
    {
        auto events = std::vector<std::string>{};
        for (auto const& link : links.links)
        {
            events.push_back(link.stripped);
        }
        return json_array_text(events);
    }

} // namespace

auto handle_client_space_hierarchy(HomeserverRuntime& runtime, std::string_view user_id,
                                   SpaceHierarchyRequest const& request) -> SpaceHierarchyResult
{
    if (!room_exists(runtime.database.persistent_store, request.room_id))
    {
        return {404U, matrix_error("M_NOT_FOUND", "room not found")};
    }

    auto constexpr default_limit = std::size_t{100U};
    auto constexpr default_max_depth = std::size_t{3U};
    auto constexpr hard_max_depth = std::size_t{10U};

    auto limit = request.limit.value_or(default_limit);
    if (limit == 0U)
    {
        return {400U, matrix_error("M_INVALID_PARAM", "limit must be greater than zero")};
    }
    limit = std::min(limit, request.max_rooms);

    auto from = PaginationToken{};
    from.room_id = request.room_id;
    from.max_depth = std::min(request.max_depth.value_or(default_max_depth), hard_max_depth);
    from.suggested_only = request.suggested_only;
    from.at = Place{request.room_id};
    if (request.from.has_value() && !request.from->empty())
    {
        auto token = decode_pagination_token(*request.from);
        if (!token.has_value())
        {
            return {400U, matrix_error("M_INVALID_PARAM", "Unknown pagination token")};
        }
        if (token->room_id != from.room_id || token->max_depth != from.max_depth ||
            token->suggested_only != from.suggested_only)
        {
            return {400U, matrix_error("M_INVALID_PARAM",
                                       "max_depth and suggested_only cannot change on paginated requests")};
        }
        from = std::move(*token);
    }

    auto walk = HierarchyWalk{runtime, user_id, request.client_key, std::move(from), limit};
    switch (walk.run())
    {
    case HierarchyWalk::Outcome::forbidden:
        return {403U, matrix_error("M_FORBIDDEN", "You are not allowed to view this room.")};
    case HierarchyWalk::Outcome::refused: {
        auto refusal = SpaceHierarchyResult{
            429U, matrix_error("M_LIMIT_EXCEEDED", "too many concurrent remote lookups, retry shortly")};
        refusal.retry_after_ms = runtime.client_outbound_proxy_policy.retry_after_ms;
        return refusal;
    }
    case HierarchyWalk::Outcome::page:
        break;
    }

    auto response = JsonFields{};
    response.emplace("rooms", json_array_text(walk.rooms()));
    if (auto const& next = walk.next(); next.has_value())
    {
        auto const next_token = encode_bounded_token(*next);
        if (next_token.empty())
        {
            return {500U, matrix_error("M_UNKNOWN", "failed to serialize hierarchy response")};
        }
        add_field(response, "next_batch", json_str(next_token));
    }
    auto answer = SpaceHierarchyResult{200U, json_object_text(response)};
    answer.rooms_visited = walk.rooms_visited();
    answer.state_bytes_read = walk.state_bytes_read();
    return answer;
}

auto handle_client_room_summary(HomeserverRuntime& runtime, std::string_view user_id, std::string_view room_id_or_alias,
                                std::vector<std::string> const& via, std::string const& client_key)
    -> SpaceHierarchyResult
{
    auto const& store = runtime.database.persistent_store;
    auto const authenticated = !user_id.empty();

    auto const refuse = [authenticated]() -> SpaceHierarchyResult {
        return summary_refusal(authenticated);
    };

    auto room_id = std::string{};
    if (room_id_or_alias.starts_with('#'))
    {
        // Only an alias in this server's directory resolves; resolving one on another server would
        // be a federation call (see the header).
        auto const mapping = database::find_room_alias(store, room_id_or_alias);
        if (!mapping.has_value())
        {
            return refuse();
        }
        room_id = mapping->room_id;
    }
    else
    {
        room_id = std::string{room_id_or_alias};
    }
    if (!room_exists(store, room_id))
    {
        // Local state, when held, always answers (above); only a room this server holds none of is asked for.
        if (via.empty() || !room_id_is_askable(room_id))
        {
            return refuse();
        }
        return remote_room_summary(runtime, user_id, room_id, via, client_key);
    }

    // One room: the budget bounds the rooms its join rule names, and the rest is its own few state events.
    auto& summaries = runtime.public_room_summaries;
    auto budget = ReadBudget{};
    auto answers = NamedRoomAnswers{};
    auto const room = read_room_access(store, summaries, budget, room_id);
    auto const membership = authenticated ? read_membership(store, budget, room_id, user_id) : std::nullopt;
    auto const visible = authenticated ? (can_view_room_client(store, budget, user_id, room, membership, answers) ||
                                          (membership.has_value() && *membership == "knock"))
                                       : open_to_anyone(room);
    if (!visible)
    {
        auto refusal = refuse();
        refusal.state_bytes_read = budget.bytes_read();
        return refusal;
    }

    // RoomSummary has no `children_state`; that belongs to a hierarchy chunk.
    auto summary = room_summary_fields(store, summaries, budget, room);
    if (membership.has_value())
    {
        add_field(summary, "membership", json_str(*membership));
    }
    auto answer = SpaceHierarchyResult{200U, json_object_text(summary)};
    answer.state_bytes_read = budget.bytes_read();
    return answer;
}

auto answer_federation_space_hierarchy(HomeserverRuntime& runtime, std::string_view room_id, bool suggested_only,
                                       std::string_view origin) -> SpaceHierarchyResult
{
    auto const& store = runtime.database.persistent_store;
    auto& summaries = runtime.public_room_summaries;
    auto const our_server = std::string{runtime.config.server().server_name};
    auto budget = ReadBudget{};
    auto answers = NamedRoomAnswers{};
    auto const answered = [&budget](std::uint16_t status, std::string body) {
        auto result = SpaceHierarchyResult{status, std::move(body)};
        result.state_bytes_read = budget.bytes_read();
        return result;
    };

    if (!room_exists(store, room_id))
    {
        return answered(404U, {});
    }
    auto const space = read_room_access(store, summaries, budget, room_id);
    if (!can_view_room_federation(store, budget, space, origin, answers))
    {
        return answered(404U, {});
    }
    auto fields = room_summary_fields(store, summaries, budget, space);
    budget.require_payment();

    auto const links =
        is_space(space) ? read_links_smallest_first(store, budget, our_server, room_id, suggested_only) : SpaceLinks{};
    fields.insert_or_assign("children_state", children_state_text(links));

    auto children = std::vector<std::string>{};
    auto inaccessible = std::vector<std::string>{};
    for (auto const& link : links.links)
    {
        if (!room_exists(store, link.room_id))
        {
            // Spec: "Rooms which the responding server cannot provide details on will be
            // outright excluded from the response instead."
            continue;
        }
        auto const child = read_room_access(store, summaries, budget, link.room_id);
        auto const visible = can_view_room_federation(store, budget, child, origin, answers);
        auto child_fields = visible ? room_summary_fields(store, summaries, budget, child) : JsonFields{};
        if (budget.exhausted())
        {
            // No details can be given on this child and those after it, so they are excluded, never called
            // inaccessible: the room's `children_state` names them, and the requesting server can ask for each.
            break;
        }
        if (!visible)
        {
            if (auto id = json_text(json_str(link.room_id)); id.has_value())
            {
                inaccessible.push_back(std::move(*id));
            }
            continue;
        }
        auto const child_links =
            is_space(child) ? read_links_smallest_first(store, budget, our_server, child.room_id, suggested_only)
                            : SpaceLinks{};
        if (child_links.complete)
        {
            child_fields.insert_or_assign("children_state", children_state_text(child_links));
        }
        // The spec's chunk of a child has no `children_state`: without one the requesting server asks for the child.
        children.push_back(json_object_text(child_fields));
    }

    auto response = JsonFields{};
    response.emplace("room", json_object_text(fields));
    response.emplace("children", json_array_text(children));
    response.emplace("inaccessible_children", json_array_text(inaccessible));
    return answered(200U, json_object_text(response));
}

auto build_federation_space_hierarchy_response(HomeserverRuntime& runtime, std::string_view room_id,
                                               bool suggested_only, std::string_view origin) -> std::string
{
    return answer_federation_space_hierarchy(runtime, room_id, suggested_only, origin).body;
}

} // namespace merovingian::homeserver
