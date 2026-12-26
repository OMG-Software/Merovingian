// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/SpaceHierarchyRequest.hpp"
#include "merovingian/homeserver/SpaceHierarchyResult.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace merovingian::homeserver
{

// The most rooms a GET /hierarchy walk looks at over all its pages, whatever the size of the space (ADR-0345). A room
// beyond it is not listed and the answer carries no `next_batch` for it.
inline constexpr std::size_t max_hierarchy_walk_visits = 4096U;

// The bytes of stored events and remote answers that one hierarchy or room summary request parses, with `runtime.mutex`
// held (ADR-0902). 1 MiB is some 300 ordinary rooms or 2,000 ordinary links, and takes about 50 ms to parse at worst.
// One read of a request may cost more than is left, so that every page gets past the place it starts at.
inline constexpr std::size_t max_hierarchy_state_bytes = 1024U * 1024U;

// The JSON values that the same request may parse, counted as parse_cost_of does (ADR-0981): 1 MiB of small members
// takes many times longer to parse than 1 MiB of long strings.
inline constexpr std::uint64_t max_hierarchy_state_values = std::uint64_t{128U} * 1024U;

// The most links read for the `children_state` of one room chunk (ADR-0902); the next page lists the space again with
// the links after them.
inline constexpr std::size_t max_hierarchy_links_per_chunk = 1024U;

// Client-Server API: GET /_matrix/client/v1/rooms/{roomId}/hierarchy
// Spec: Matrix v1.19 Client-Server API §Spaces / Discovering rooms within spaces
// A page ends at its `limit` or when `max_hierarchy_state_bytes` are used up, which may leave it short or empty; its
// `next_batch` then names the place it stopped at; so it does when the page may ask other servers for no more rooms. A
// space with more links than a whole page can carry is listed on several pages, each with the next part of its
// `children_state` (ADR-0902).
[[nodiscard]] auto handle_client_space_hierarchy(HomeserverRuntime& runtime, std::string_view user_id,
                                                 SpaceHierarchyRequest const& request) -> SpaceHierarchyResult;

// Client-Server API: GET /_matrix/client/v1/room_summary/{roomIdOrAlias}
// Spec: Matrix v1.19 Client-Server API, "Room Summaries" (added in v1.15).
//
// `user_id` is empty for an unauthenticated caller. A room this server holds state for is answered
// from that state, whatever `via` says. A room it holds no state for is asked for over federation
// (`GET /_matrix/federation/v1/hierarchy/{roomId}`, the `room` chunk) from at most 3 of the `via`
// servers (grammar-checked by the caller, this server's own name skipped), under one ADR-0079
// slot and one `OutboundDeadline`, and shown only if the remote summary's own `join_rule`,
// `world_readable` and `allowed_room_ids` let the caller see it. With no slot the answer is
// 429 (`retry_after_ms` set) at once. The caller holds `runtime.mutex`; it is released only around
// each network call. An alias is resolved only in this server's directory.
//
// An unauthenticated caller sees a room whose join rule is `public`, `knock` or `knock_restricted`
// or whose history visibility is `world_readable`; any other room, and a room that does not exist,
// is refused alike with 401 `M_MISSING_TOKEN`. An authenticated caller sees what the hierarchy
// would show them, plus a room they have knocked on; any other room, and a room that does not
// exist, is 404 `M_NOT_FOUND`.
[[nodiscard]] auto handle_client_room_summary(HomeserverRuntime& runtime, std::string_view user_id,
                                              std::string_view room_id_or_alias, std::vector<std::string> const& via,
                                              std::string const& client_key) -> SpaceHierarchyResult;

// Server-Server API: GET /_matrix/federation/v1/hierarchy/{roomId}
// Status 200 with the canonical-JSON response body, or 404 with an empty body when the room is unknown or `origin`
// could not peek or join it. The endpoint has no pages, so one answer draws on one `max_hierarchy_state_bytes`
// (ADR-0902): the room's links first, the smallest first, then its children. A child the budget does not reach is in
// neither `children` nor `inaccessible_children`, and a child space whose links were not all read has no
// `children_state`; the requesting server asks for those rooms themselves.
[[nodiscard]] auto answer_federation_space_hierarchy(HomeserverRuntime& runtime, std::string_view room_id,
                                                     bool suggested_only, std::string_view origin)
    -> SpaceHierarchyResult;

// The body of answer_federation_space_hierarchy.
// Returns the canonical-JSON response body for the requesting server `origin`,
// or an empty string when the room is unknown or `origin` could not peek or
// join it. A restricted room counts as joinable by `origin` only while a user
// of `origin` is joined to one of the rooms its join rule names.
[[nodiscard]] auto build_federation_space_hierarchy_response(HomeserverRuntime& runtime, std::string_view room_id,
                                                             bool suggested_only, std::string_view origin)
    -> std::string;

} // namespace merovingian::homeserver
