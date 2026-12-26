// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/database/PersistentStore.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

namespace merovingian::sync
{

class HistoryVisibility;

// GET /relations?recurse=true (ADR-0475): the most levels of relationships walked, direct ones being the
// first. The spec asks for at least 3 and sets no maximum.
inline constexpr std::int64_t relations_max_depth{3};
// The most relation-bearing events offered to the walk beyond the first level, however the graph is
// shaped, so a client that builds a wide tree cannot make one request do unbounded work under the lock.
inline constexpr std::size_t relations_max_indirect_examined{2048U};

// What one GET /relations asks for. The views belong to the request.
struct RelationsQuery final
{
    std::string_view room_id{};
    std::string_view event_id{};
    std::optional<std::string_view> rel_type{};
    std::optional<std::string_view> event_type{};
    bool recurse{false};
    // Oldest first; otherwise newest first.
    bool forward{false};
    // Stream orderings that bound the page, both included.
    std::optional<std::uint64_t> from{};
    std::optional<std::uint64_t> to{};
    std::size_t limit{0U};
    // The most rows the page looks at, whether they are visible, or asked for, or not.
    std::size_t rows{0U};
};

struct RelationsPage final
{
    // The page's events, in the order asked for. relation_tag_matches() chose them: when libsodium can make no tags, a
    // filter takes none. The caller, which parses them for the answer, compares the `rel_type` and the type once more.
    std::vector<database::PersistentEvent const*> events{};
    // Where the next page starts: absent when nothing is left in the range asked for.
    std::optional<std::uint64_t> next{};
    // The nearest event before this page: absent when there is none.
    std::optional<std::uint64_t> previous{};
    // The levels of relationships the walk completed.
    std::int64_t depth{0};
    // Bytes of event JSON charged for the page: a test proves the bound by count, not by time.
    std::size_t bytes_spent{0U};
    // Rows looked at to fill the page, for the same purpose.
    std::size_t rows_examined{0U};
};

// The events that relate to `query.event_id` (ADR-0475, ADR-0990). They are found through the relation index of the
// event table, from the page's start on, so choosing them parses no event and costs no more for an event that many
// others relate to. The page then ends at its `limit`, at `rows`, or after room_page_event_bytes of the events it
// returns, and `next` names the first event it did not deal with, so no event is lost or given twice.
[[nodiscard]] auto read_relations_page(database::PersistentStore const& store, HistoryVisibility& visibility,
                                       RelationsQuery const& query) -> RelationsPage;

} // namespace merovingian::sync
