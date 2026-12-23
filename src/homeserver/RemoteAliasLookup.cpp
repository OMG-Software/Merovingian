// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/RemoteAliasLookup.hpp"

#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/core/QueryParams.hpp"
#include "merovingian/core/SecretBuffer.hpp"
#include "merovingian/events/Limits.hpp"
#include "merovingian/federation/OutboundTransactionSupport.hpp"
#include "merovingian/federation/Security.hpp"
#include "merovingian/homeserver/BoundedOutboundLimits.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/KeyServerCache.hpp"
#include "merovingian/homeserver/LocalHttpRouter.hpp"
#include "merovingian/homeserver/OutboundDeadline.hpp"
#include "merovingian/homeserver/RoomService.hpp"
#include "merovingian/homeserver/RuntimeLockRelease.hpp"

#include <algorithm>
#include <chrono>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <variant>

namespace merovingian::homeserver
{
namespace
{

    [[nodiscard]] auto member_value(canonicaljson::Object const& object,
                                    std::string_view key) -> canonicaljson::Value const*
    {
        auto const found = std::ranges::find_if(object, [key](canonicaljson::ObjectMember const& member) {
            return member.key == key;
        });
        return found == object.end() ? nullptr : found->value.get();
    }

    // Appendices, "Room IDs": "!" and an opaque part, at most 255 bytes in all. From room version 12 an ID has no
    // domain, so none is asked for.
    [[nodiscard]] auto room_id_is_acceptable(std::string_view room_id) noexcept -> bool
    {
        return room_id.size() >= 2U && room_id.size() <= events::max_id_length_bytes && room_id.starts_with('!');
    }

    // An answer of 1 MiB holds about 45,000 names of a real server's length (ADR-0915). Without a limit, one of tiny
    // values would take some 40 times its size as a tree.
    constexpr auto max_alias_answer_values = std::size_t{65536U};

    // The room and at most `max_servers` servers of a directory answer; nullopt when it lacks either member or
    // the room ID is none. An entry that is no server name, a repeat, or `our_server` is passed over and does not use
    // up a place. The parsed tree is freed before this returns.
    [[nodiscard]] auto parse_remote_alias(std::string_view body, std::string_view our_server,
                                          std::size_t max_servers) -> std::optional<RemoteAlias>
    {
        auto const parsed = canonicaljson::parse_lossless(body, max_alias_answer_values);
        auto const* object = parsed.error == canonicaljson::ParseError::none
                                 ? std::get_if<canonicaljson::Object>(&parsed.value.storage())
                                 : nullptr;
        if (object == nullptr)
        {
            return std::nullopt;
        }
        auto const* const room_value = member_value(*object, "room_id");
        auto const* const servers_value = member_value(*object, "servers");
        auto const* const room_id = room_value == nullptr ? nullptr : std::get_if<std::string>(&room_value->storage());
        auto const* const servers =
            servers_value == nullptr ? nullptr : std::get_if<canonicaljson::Array>(&servers_value->storage());
        if (room_id == nullptr || !room_id_is_acceptable(*room_id) || servers == nullptr)
        {
            return std::nullopt;
        }
        auto result = RemoteAlias{*room_id, {}, {}};
        // Views into the parsed answer, which outlives the set.
        auto seen = std::unordered_set<std::string_view>{};
        for (auto const& entry : *servers)
        {
            if (result.servers.size() >= max_servers)
            {
                break;
            }
            auto const* const server = std::get_if<std::string>(&entry.storage());
            if (server != nullptr && *server != our_server && federation::server_name_is_valid(*server) &&
                seen.insert(*server).second)
            {
                result.servers.push_back(*server);
            }
        }
        return result;
    }

} // namespace

auto look_up_remote_alias(HomeserverRuntime& runtime, RuntimeLock& guard, std::string_view alias_server,
                          std::string_view room_alias, std::uint32_t deadline_seconds) -> RemoteAlias
{
    // Everything read from the runtime is read here, under the lock.
    wire_federation_callbacks(runtime);
    auto const signing_key = ensure_runtime_server_signing_key(runtime);
    auto const key_id = signing_key.has_value() ? signing_key->key_id : std::string{};
    auto secret = core::SecretBuffer{runtime.database.signing_secret_key.bytes()};
    auto const our_server = std::string{runtime.config.server().server_name};
    auto const max_servers = std::max(std::size_t{1U}, std::size_t{runtime.federation.config.join_max_candidates});
    auto const limits = std::optional<BoundedOutboundLimits>{
        BoundedOutboundLimits{OutboundDeadline{deadline_seconds},
                              std::chrono::seconds{runtime.client_outbound_proxy_policy.worker_margin_seconds}}
    };
    auto const transaction = federation::make_outbound_transaction(
        std::string{alias_server}, "GET",
        "/_matrix/federation/v1/query/directory?room_alias=" + core::percent_encode_path_component(room_alias),
        our_server, {});

    // Declared before the answer, so the answer and its parsed tree are freed before the lock is taken again.
    auto const released = RuntimeLockRelease{guard};
    // Unverified (ADR-0349): the room ID and the servers are the remote server's word.
    auto const answer =
        perform_outbound_call(runtime, OutboundAnswerTrust::unverified, {}, transaction, key_id, std::move(secret),
                              "room.join.alias_lookup_failed", deadline_seconds, max_remote_alias_answer_bytes, limits);
    if (!answer.ok)
    {
        return RemoteAlias{{}, {}, "Failed to resolve room alias on remote server"};
    }
    // The release above drops every level this thread holds. Should that ever stop being true, the join fails here
    // rather than read a remote server's answer while every other request waits.
    auto alias = runtime.mutex.held_by_current_thread() ? std::optional<RemoteAlias>{}
                                                        : parse_remote_alias(answer.body, our_server, max_servers);
    if (!alias.has_value())
    {
        return RemoteAlias{{}, {}, "Remote server returned malformed room alias data"};
    }
    return *std::move(alias);
}

} // namespace merovingian::homeserver
