// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "merovingian/appservice/AppserviceRegistry.hpp"
#include "merovingian/federation/PublicRoomsFilter.hpp"
#include "merovingian/federation/PublicRoomsRequest.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/LocalDatabase.hpp"
#include "merovingian/homeserver/PublicRoomSummaryCache.hpp"
#include "merovingian/homeserver/PublicRoomsScope.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

// The published room directory listing, the one implementation behind GET and POST
// /_matrix/client/v3/publicRooms and GET and POST /_matrix/federation/v1/publicRooms (ADR-0460).
namespace merovingian::homeserver
{

// One page of a listing never exceeds this many bytes, whatever `limit` says: a room's name, topic, alias
// and avatar can each reach an event's 64 KiB, and to write them takes most of the time of a request that parses
// nothing (ADR-0981). It holds more than 1,000 rooms with ordinary texts. A worker fits the answer in an IPC frame,
// escaped (at most twice the size) and again base64-encoded (kIpcMaxFrameBytes is 24 MiB). A page always holds at
// least one room, so paging always advances.
inline constexpr auto max_public_rooms_page_bytes = std::size_t{1024U * 1024U};

// The bytes one filtered or searched directory request may read in all (C24, ADR-0724): of the room state events it
// parses, and of the texts it takes from the summaries (ADR-0981). A request that has spent it stops examining rooms:
// the rooms not yet examined are not listed, and the answer is shorter than the directory holds. The rooms it did
// parse cost the next request little, so that one gets further.
inline constexpr auto max_public_rooms_examined_bytes = std::uint64_t{4U * 1024U * 1024U};

// The bytes that the entries of one page may be made from, whatever `limit` says, counted in the same way (ADR-0976):
// the padding of an event is parsed and never reaches the page. The page ends before the first room that does not fit,
// but its first room is always served, so paging always advances.
inline constexpr auto max_public_rooms_page_state_bytes = std::uint64_t{4U * 1024U * 1024U};

// The JSON values that each of these budgets lets a request parse, beside the first room it parses (ADR-0981). It is
// the number of values, and not the number of bytes, that most of the time to parse an event goes by.
inline constexpr auto max_public_rooms_parsed_values = std::uint64_t{128U * 1024U};

// The prefix of every `instance_id` minted for one protocol of one appservice (ADR-0192):
// `<registration id>:<protocol>:`, both parts percent-encoded so the colons between them are the only
// colons and a registration id or protocol containing one cannot make two pairs collide.
[[nodiscard]] auto thirdparty_instance_id_prefix(std::string_view registration_id, std::string_view protocol)
    -> std::string;

// The scope a request's network parameters name. An id that names no network of any registered
// appservice lists nothing, rather than falling back to the homeserver's own directory the requester did
// not ask for.
[[nodiscard]] auto public_rooms_scope(appservice::AppserviceRegistry const& registry, bool include_all_networks,
                                      std::string_view third_party_instance_id) -> PublicRoomsScope;

// One page of the listing, as the 200 response body of any of the four endpoints. `limit` is the most
// rooms to return and the caller has already capped it; 0 is treated as 1. The caller holds runtime.mutex.
// Offsets count the rooms the filter and scope select, in the order of `database.rooms`. `summaries` is what earlier
// requests read from this database.
[[nodiscard]] auto public_rooms_response_json(LocalDatabase const& database, PublicRoomSummaryCache& summaries,
                                              federation::PublicRoomsFilter const& filter, std::size_t limit,
                                              std::size_t since_offset, PublicRoomsScope const& scope = {},
                                              std::size_t max_page_bytes = max_public_rooms_page_bytes,
                                              std::uint64_t max_examined_bytes = max_public_rooms_examined_bytes,
                                              std::uint64_t max_page_state_bytes = max_public_rooms_page_state_bytes)
    -> std::string;

// The federation endpoint's answer for an authenticated request: caps `limit` at the operator's
// server.client_api.max_public_rooms_page_size, resolves the scope and lists. Takes runtime.mutex itself
// and makes no network call. Runs in main; a worker relays here (ADR-0461).
[[nodiscard]] auto serve_federation_public_rooms(HomeserverRuntime& runtime,
                                                 federation::PublicRoomsRequest const& request) -> std::string;

} // namespace merovingian::homeserver
