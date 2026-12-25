// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/sync/TimelineEventSelector.hpp"

#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/trust_safety/IgnoreList.hpp"

#include <algorithm>
#include <string_view>
#include <variant>

namespace merovingian::sync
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

TimelineEventSelector::TimelineEventSelector(RoomFilter const& filter,
                                             std::unordered_set<std::string> const& ignored_senders,
                                             HistoryVisibility& visibility, EventReadBudget& reads)
    : m_filter{filter}
    , m_names_types{!filter.timeline.types.empty() || !filter.timeline.not_types.empty()}
    , m_contains_url{filter.timeline.contains_url}
    , m_ignored{ignored_senders}
    , m_visibility{visibility}
    , m_reads{reads}
{
}

auto TimelineEventSelector::judge(database::PersistentEvent const& event) -> Verdict
{
    if (auto const listed = passes_lists(event, true); listed != Verdict::shown)
    {
        return listed;
    }
    auto const visible = m_visibility.can_see(event, m_reads);
    if (m_reads.refused())
    {
        return Verdict::unread;
    }
    return visible ? Verdict::shown : Verdict::withheld;
}

auto TimelineEventSelector::judge_own_leave(database::PersistentEvent const& event) -> Verdict
{
    return passes_lists(event, false);
}

auto TimelineEventSelector::passes_lists(database::PersistentEvent const& event, bool apply_ignored) -> Verdict
{
    // The row holds the sender, so the sender lists cost no parse.
    if (!m_filter.event_passes({}, event.sender_user_id))
    {
        return Verdict::withheld;
    }
    auto const filter_reads = m_names_types || m_contains_url.has_value();
    auto const ignored = apply_ignored && m_ignored.contains(event.sender_user_id);
    if (!filter_reads && !ignored)
    {
        return Verdict::shown;
    }
    if (!filter_reads)
    {
        if (!m_reads.spend_search(event.json.size()))
        {
            return Verdict::unread;
        }
        if (event.json.find("\"state_key\"") == std::string::npos)
        {
            return Verdict::withheld;
        }
    }
    auto const parsed = m_reads.parse(event);
    if (!parsed.has_value())
    {
        return Verdict::unread;
    }
    // An event that is not a JSON object has no type and no content, and is no state event.
    auto type = std::string_view{};
    auto has_url = false;
    auto is_state_event = false;
    if (auto const* object = std::get_if<canonicaljson::Object>(&parsed.value().storage()); object != nullptr)
    {
        auto const* type_value = member_of(*object, "type");
        auto const* text = type_value == nullptr ? nullptr : std::get_if<std::string>(&type_value->storage());
        type = text == nullptr ? std::string_view{} : std::string_view{*text};
        auto const* content_value = member_of(*object, "content");
        auto const* content =
            content_value == nullptr ? nullptr : std::get_if<canonicaljson::Object>(&content_value->storage());
        has_url = content != nullptr && member_of(*content, "url") != nullptr;
        is_state_event = member_of(*object, "state_key") != nullptr;
    }
    if (m_contains_url.has_value() && *m_contains_url != has_url)
    {
        return Verdict::withheld;
    }
    if (m_names_types)
    {
        // A pattern with a '*' before its last character is searched for in the type, so each costs a read of it.
        if (!m_reads.spend_parse(type.size() * m_filter.inner_wildcard_patterns()))
        {
            return Verdict::unread;
        }
        if (!m_filter.event_passes(type, event.sender_user_id))
        {
            return Verdict::withheld;
        }
    }
    auto const suppressed =
        ignored && trust_safety::is_delivery_suppressed(m_ignored, event.sender_user_id, is_state_event);
    return suppressed ? Verdict::withheld : Verdict::shown;
}

} // namespace merovingian::sync
