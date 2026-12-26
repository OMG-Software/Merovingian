// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/PushRecipientRulesCache.hpp"

#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/core/ParseMemoryGate.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/homeserver/DefaultPushRuleset.hpp"
#include "merovingian/homeserver/StoredPushRules.hpp"
#include "merovingian/push/PushRules.hpp"
#include "merovingian/push/UserPushRules.hpp"
#include "merovingian/trust_safety/IgnoreList.hpp"

#include <iterator>
#include <optional>
#include <utility>
#include <variant>
#include <vector>

namespace merovingian::homeserver
{
namespace
{

    constexpr auto ignore_list_type = std::string_view{"m.ignored_user_list"};

    [[nodiscard]] auto memory_of(std::vector<push::PushRule> const& rules) noexcept -> std::size_t
    {
        auto bytes = rules.capacity() * sizeof(push::PushRule);
        for (auto const& rule : rules)
        {
            bytes += rule.rule_id.capacity() + rule.content_pattern.capacity() +
                     rule.conditions.capacity() * sizeof(push::PushCondition);
            for (auto const& condition : rule.conditions)
            {
                bytes += condition.key.capacity() + condition.pattern.capacity() + condition.is.capacity();
                auto const* text =
                    condition.value.has_value() ? std::get_if<std::string>(&condition.value->storage()) : nullptr;
                bytes += text == nullptr ? 0U : text->capacity();
            }
        }
        return bytes;
    }

    [[nodiscard]] auto memory_of(PushRecipientRules const& rules) noexcept -> std::size_t
    {
        // A node, its hash and link, its bucket, and what the allocator adds.
        constexpr auto set_entry_bytes = sizeof(std::string) + 48U;
        auto bytes = sizeof(PushRecipientRules) + memory_of(rules.ruleset.override_rules) +
                     memory_of(rules.ruleset.content_rules) + memory_of(rules.ruleset.room_rules) +
                     memory_of(rules.ruleset.sender_rules) + memory_of(rules.ruleset.underride_rules);
        for (auto const& user : rules.ignored_users)
        {
            bytes += set_entry_bytes + user.capacity();
        }
        return bytes;
    }

    // Whether the text of an ignore list may name `sender`. A user ID needs no escape in JSON, so a list written with
    // escapes is taken to name everybody.
    [[nodiscard]] auto may_ignore(std::string_view list, std::string_view sender) -> bool
    {
        return list.find('\\') != std::string_view::npos ||
               list.find('"' + std::string{sender} + '"') != std::string_view::npos;
    }

} // namespace

PushRecipientRulesCache::PushRecipientRulesCache(std::size_t capacity) noexcept
    : m_capacity{capacity}
{
}

auto PushRecipientRulesCache::find(database::PersistentStore const& store, std::string_view user_id,
                                   std::string_view sender, std::size_t max_user_rules, PushFanoutBudget& budget)
    -> Found
{
    auto const revision = database::account_data_revision(store, user_id);
    if (auto const kept = m_by_user.find(std::string{user_id}); kept != m_by_user.end())
    {
        auto const entry = kept->second;
        if (revision == entry->revision && entry->max_user_rules == max_user_rules)
        {
            m_entries.splice(m_entries.begin(), m_entries, entry);
            return {entry->rules, true};
        }
        erase(entry);
    }

    auto const stored_rules =
        database::find_account_data_content(store, user_id, std::string_view{}, push_rules_account_data_type);
    auto const stored_list = database::find_account_data_content(store, user_id, std::string_view{}, ignore_list_type);
    auto const bytes =
        (stored_rules.has_value() ? stored_rules->size() : 0U) + (stored_list.has_value() ? stored_list->size() : 0U);
    auto const refusals_before = core::ParseMemoryGate::refusals_on_this_thread();
    auto own = budget.pay_for_rules(bytes);
    auto rules = PushRecipientRules{};
    if (own)
    {
        ++m_users_parsed;
        m_bytes_parsed += bytes;
        rules.ruleset = load_push_ruleset(store, user_id, max_user_rules);
        if (stored_list.has_value())
        {
            rules.ignored_users = trust_safety::parse_ignored_user_list(*stored_list);
        }
        // A row that could not be read for want of memory reads as an empty one.
        own = core::ParseMemoryGate::refusals_on_this_thread() == refusals_before;
    }
    if (!own)
    {
        m_not_kept.ruleset = push::parse_push_ruleset(
            push::UserPushRules{default_push_ruleset(user_id), canonicaljson::Object{}, max_user_rules}.ruleset());
        m_not_kept.ignored_users.clear();
        if (stored_list.has_value() && may_ignore(*stored_list, sender))
        {
            m_not_kept.ignored_users.insert(std::string{sender});
        }
        return {m_not_kept, false};
    }
    auto const memory = memory_of(rules);
    if (!revision.has_value() || memory > m_capacity)
    {
        m_not_kept = std::move(rules);
        return {m_not_kept, true};
    }
    while (m_memory + memory > m_capacity)
    {
        erase(std::prev(m_entries.end()));
    }
    m_entries.push_front(Entry{std::string{user_id}, *revision, max_user_rules, memory, std::move(rules)});
    m_memory += memory;
    try
    {
        m_by_user.emplace(m_entries.front().user_id, m_entries.begin());
    }
    catch (...)
    {
        m_memory -= memory;
        m_entries.pop_front();
        throw;
    }
    return {m_entries.front().rules, true};
}

auto PushRecipientRulesCache::users_parsed() const noexcept -> std::uint64_t
{
    return m_users_parsed;
}

auto PushRecipientRulesCache::bytes_parsed() const noexcept -> std::uint64_t
{
    return m_bytes_parsed;
}

auto PushRecipientRulesCache::size() const noexcept -> std::size_t
{
    return m_entries.size();
}

auto PushRecipientRulesCache::memory() const noexcept -> std::size_t
{
    return m_memory;
}

auto PushRecipientRulesCache::erase(Entries::iterator entry) -> void
{
    m_memory -= entry->memory;
    m_by_user.erase(entry->user_id);
    m_entries.erase(entry);
}

} // namespace merovingian::homeserver
