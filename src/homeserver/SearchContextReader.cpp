// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/SearchContextReader.hpp"

#include "merovingian/canonicaljson/ObjectMember.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/sync/HistoryVisibility.hpp"
#include "merovingian/sync/ParsedEvent.hpp"
#include "merovingian/sync/PreparedRoomEventFilter.hpp"
#include "merovingian/trust_safety/IgnoreList.hpp"

#include <algorithm>
#include <cstddef>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>
#include <variant>

namespace merovingian::homeserver
{

namespace
{

    [[nodiscard]] auto member_of(canonicaljson::Object const& object, std::string_view key)
        -> canonicaljson::Value const*
    {
        auto const found = std::ranges::find(object, key, &canonicaljson::ObjectMember::key);
        return found == object.end() ? nullptr : found->value.get();
    }

} // namespace

SearchContextReader::SearchContextReader(sync::PreparedRoomEventFilter const& filter,
                                         std::unordered_set<std::string> const& ignored,
                                         sync::HistoryVisibility& visibility, std::size_t rows, std::size_t bytes)
    : m_filter{filter}
    , m_ignored{ignored}
    , m_visibility{visibility}
    , m_reads{bytes, rows}
{
}

auto SearchContextReader::before(std::span<database::PersistentEvent const* const> timeline, std::size_t position,
                                 std::size_t limit) -> Side
{
    auto side = Side{{}, timeline[position]->stream_ordering};
    auto last_row = side.token;
    for (auto index = position; index > 0U && side.events.size() < limit; --index)
    {
        auto const& row = *timeline[index - 1U];
        if (!take(row, side))
        {
            side.token = last_row;
            break;
        }
        last_row = row.stream_ordering;
    }
    return side;
}

auto SearchContextReader::after(std::span<database::PersistentEvent const* const> timeline, std::size_t position,
                                std::size_t limit) -> Side
{
    auto side = Side{{}, timeline[position]->stream_ordering};
    auto last_row = side.token;
    for (auto index = position + 1U; index < timeline.size() && side.events.size() < limit; ++index)
    {
        auto const& row = *timeline[index];
        if (!take(row, side))
        {
            side.token = last_row;
            break;
        }
        last_row = row.stream_ordering;
    }
    return side;
}

auto SearchContextReader::take(database::PersistentEvent const& row, Side& side) -> bool
{
    // The first refusal ends every later walk of the request, so what the results hold does not depend on which later
    // rows happen to be small enough.
    if (m_reads.refused() || !m_reads.spend_row())
    {
        return false;
    }
    ++m_rows_examined;
    switch (verdict_on(row))
    {
    case Verdict::unread:
        return false;
    case Verdict::withheld:
        return true;
    case Verdict::shown:
        break;
    }
    // The answer parses and holds the event again, once for each match it is a neighbour of.
    if (!m_reads.spend_parse(row.json.size()))
    {
        return false;
    }
    side.events.push_back(std::cref(row));
    side.token = row.stream_ordering;
    return true;
}

auto SearchContextReader::verdict_on(database::PersistentEvent const& row) -> Verdict
{
    if (auto const known = m_verdicts.find(&row); known != m_verdicts.end())
    {
        return known->second;
    }
    auto const verdict = judge(row);
    if (verdict != Verdict::unread)
    {
        m_verdicts.emplace(&row, verdict);
    }
    return verdict;
}

auto SearchContextReader::judge(database::PersistentEvent const& row) -> Verdict
{
    auto const parsed = m_reads.parse(row);
    if (!parsed.has_value())
    {
        return Verdict::unread;
    }
    // An event that is not a JSON object has no type and is no state event, as elsewhere.
    auto type = std::string_view{};
    auto is_state_event = false;
    if (auto const* object = std::get_if<canonicaljson::Object>(&parsed.value().storage()); object != nullptr)
    {
        auto const* type_value = member_of(*object, "type");
        auto const* text = type_value == nullptr ? nullptr : std::get_if<std::string>(&type_value->storage());
        type = text == nullptr ? std::string_view{} : std::string_view{*text};
        is_state_event = member_of(*object, "state_key") != nullptr;
    }
    // A pattern with a '*' before its last character is searched for in the type, so each one costs a read of it.
    if (!m_reads.spend_parse(type.size() * m_filter.inner_wildcard_patterns()))
    {
        return Verdict::unread;
    }
    if (!m_filter.event_passes(type, row.sender_user_id) ||
        trust_safety::is_delivery_suppressed(m_ignored, row.sender_user_id, is_state_event))
    {
        return Verdict::withheld;
    }
    // Room History Visibility: a match's context holds only events the user may see, like GET /context.
    auto const visible = m_visibility.can_see(row, m_reads);
    if (m_reads.refused())
    {
        return Verdict::unread;
    }
    return visible ? Verdict::shown : Verdict::withheld;
}

auto SearchContextReader::rows_examined() const noexcept -> std::size_t
{
    return m_rows_examined;
}

auto SearchContextReader::events_judged() const noexcept -> std::size_t
{
    return m_verdicts.size();
}

auto SearchContextReader::bytes_spent() const noexcept -> std::size_t
{
    return m_reads.bytes_spent();
}

} // namespace merovingian::homeserver
