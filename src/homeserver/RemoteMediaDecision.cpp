// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/RemoteMediaDecision.hpp"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace merovingian::homeserver
{
namespace
{

    [[nodiscard]] auto rule_entity(std::string_view server_name, std::string_view media_id) -> std::string
    {
        return canonical_media_server_name(server_name) + '/' + std::string{media_id};
    }

    [[nodiscard]] auto rule_id_for(std::string_view entity) -> std::string
    {
        return std::string{remote_media_rule_scope} + ':' + std::string{entity};
    }

    [[nodiscard]] auto make_rule(std::string_view server_name, std::string_view media_id, std::string_view action,
                                 std::string_view reason) -> database::PersistentPolicyRule
    {
        auto entity = rule_entity(server_name, media_id);
        auto rule_id = rule_id_for(entity);
        return {std::move(rule_id), std::string{remote_media_rule_scope}, std::move(entity), std::string{action},
                std::string{reason}};
    }

} // namespace

auto canonical_media_server_name(std::string_view server_name) -> std::string
{
    auto canonical = std::string{server_name};
    std::ranges::transform(canonical, canonical.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    constexpr auto default_port_suffix = std::string_view{":8448"};
    if (canonical.size() > default_port_suffix.size() && canonical.ends_with(default_port_suffix))
    {
        canonical.resize(canonical.size() - default_port_suffix.size());
    }
    return canonical;
}

auto find_remote_media_decision(database::PersistentStore const& store, std::string_view server_name,
                                std::string_view media_id) -> database::PersistentPolicyRule const*
{
    auto const entity = rule_entity(server_name, media_id);
    auto const found = std::ranges::find_if(store.policy_rules, [&entity](database::PersistentPolicyRule const& rule) {
        return rule.scope == remote_media_rule_scope && rule.entity == entity;
    });
    return found == store.policy_rules.end() ? nullptr : &*found;
}

auto remote_media_rule_for_copy(database::PersistentStore const& store, std::string_view local_media_id,
                                std::string_view action, std::string_view reason)
    -> std::optional<database::PersistentPolicyRule>
{
    auto const mapping =
        std::ranges::find(store.remote_media, local_media_id, &database::PersistentRemoteMedia::local_media_id);
    if (mapping == store.remote_media.end())
    {
        return std::nullopt;
    }
    return make_rule(mapping->server_name, mapping->media_id, action, reason);
}

auto keep_earlier_remote_media_decisions(database::PersistentStore& store) -> bool
{
    auto moderated = std::unordered_map<std::string_view, std::string_view>{};
    for (auto const& media : store.local_media)
    {
        if (media.removed || media.quarantined)
        {
            moderated.emplace(media.media_id,
                              media.removed ? remote_media_removal_action : remote_media_quarantine_action);
        }
    }
    if (moderated.empty() || store.remote_media.empty())
    {
        return true;
    }
    auto quarantined_by_admin = std::unordered_set<std::string_view>{};
    auto settled = std::unordered_set<std::string_view>{};
    for (auto const& action : store.admin_actions)
    {
        if (action.action == "media.quarantine")
        {
            quarantined_by_admin.insert(action.target);
        }
        else if (action.action == "trust_safety.policy_rule.delete")
        {
            settled.insert(action.target);
        }
    }
    for (auto const& rule : store.policy_rules)
    {
        settled.insert(rule.rule_id);
    }
    auto missing = std::vector<database::PersistentPolicyRule>{};
    for (auto const& copy : store.remote_media)
    {
        auto const found = moderated.find(copy.local_media_id);
        if (found == moderated.end() ||
            (found->second == remote_media_quarantine_action && !quarantined_by_admin.contains(copy.local_media_id)))
        {
            continue;
        }
        auto rule = make_rule(copy.server_name, copy.media_id, found->second, "decision of an earlier version");
        if (!settled.contains(rule.rule_id))
        {
            missing.push_back(std::move(rule));
        }
    }
    // The views above point into the store, so it is changed only now.
    return std::ranges::all_of(missing, [&store](database::PersistentPolicyRule const& rule) {
        return database::store_policy_rule(store, rule);
    });
}

} // namespace merovingian::homeserver
