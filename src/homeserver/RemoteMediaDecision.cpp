// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/RemoteMediaDecision.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <span>
#include <system_error>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace merovingian::homeserver
{
namespace
{

    // The usual text of an IPv4 address, or nullopt for a host that a resolver does not read as one. Read as the
    // resolver does: it also takes fewer than four parts, leading zeros and other bases (PduRecoveryLedger does too).
    [[nodiscard]] auto ipv4_text(std::string const& host) -> std::optional<std::string>
    {
        auto address = in_addr{};
        auto text = std::array<char, INET_ADDRSTRLEN>{};
        if (::inet_aton(host.c_str(), &address) == 0 ||
            ::inet_ntop(AF_INET, &address, text.data(), socklen_t{INET_ADDRSTRLEN}) == nullptr)
        {
            return std::nullopt;
        }
        return std::string{text.data()};
    }

    // The usual text of the address in an IPv6 literal, in brackets, or that of the IPv4 address it only wraps. A
    // literal that is no address is kept as it is.
    [[nodiscard]] auto ipv6_literal_text(std::string const& literal) -> std::string
    {
        auto bytes = std::array<unsigned char, 16U>{};
        if (literal.size() < 2U ||
            ::inet_pton(AF_INET6, literal.substr(1U, literal.size() - 2U).c_str(), bytes.data()) != 1)
        {
            return literal;
        }
        constexpr auto mapped = std::array<unsigned char, 12U>{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0xffU, 0xffU};
        auto text = std::array<char, INET6_ADDRSTRLEN>{};
        if (std::ranges::equal(std::span{bytes}.first<12U>(), mapped))
        {
            auto const* const written =
                ::inet_ntop(AF_INET, std::span{bytes}.last<4U>().data(), text.data(), socklen_t{INET6_ADDRSTRLEN});
            return written == nullptr ? literal : std::string{written};
        }
        auto const* const written = ::inet_ntop(AF_INET6, bytes.data(), text.data(), socklen_t{INET6_ADDRSTRLEN});
        return written == nullptr ? literal : '[' + std::string{written} + ']';
    }

    // What follows the host, ":" and a port, as this server writes it: a port is a number, and 8448 is what a name
    // without one means. Text that is no port is kept: no server is contacted under such a name.
    [[nodiscard]] auto port_suffix(std::string_view suffix) -> std::string
    {
        constexpr auto default_federation_port = std::uint16_t{8448U};
        auto port = std::uint16_t{0U};
        auto const digits = suffix.starts_with(':') ? suffix.substr(1U) : std::string_view{};
        auto const parsed = std::from_chars(digits.data(), digits.data() + digits.size(), port);
        if (digits.empty() || parsed.ec != std::errc{} || parsed.ptr != digits.data() + digits.size())
        {
            return std::string{suffix};
        }
        return port == default_federation_port ? std::string{} : ':' + std::to_string(port);
    }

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

    // The ID that the rule `rule_id` has under the canonical name of its server. The ID of another scope is returned as
    // it is.
    [[nodiscard]] auto canonical_rule_id(std::string_view rule_id) -> std::string
    {
        auto const slash = rule_id.rfind('/');
        if (!rule_id.starts_with(std::string{remote_media_rule_scope} + ':') || slash == std::string_view::npos)
        {
            return std::string{rule_id};
        }
        auto const server_at = remote_media_rule_scope.size() + 1U;
        return rule_id_for(rule_entity(rule_id.substr(server_at, slash - server_at), rule_id.substr(slash + 1U)));
    }

    // ADR-0982: gives each rule the ID that lookups ask for, when an earlier version wrote the server name in another
    // form. A removal wins over a quarantine of the same file. The new rule is stored before the old one goes, so a
    // start that is cut short leaves the file blocked and the next start continues. False when the store fails.
    [[nodiscard]] auto write_rules_under_canonical_names(database::PersistentStore& store) -> bool
    {
        auto outdated = std::vector<database::PersistentPolicyRule>{};
        for (auto const& rule : store.policy_rules)
        {
            if (rule.scope == remote_media_rule_scope && canonical_rule_id(rule.rule_id) != rule.rule_id)
            {
                outdated.push_back(rule);
            }
        }
        return std::ranges::all_of(outdated, [&store](database::PersistentPolicyRule const& rule) {
            auto renamed = rule;
            renamed.rule_id = canonical_rule_id(rule.rule_id);
            renamed.entity = renamed.rule_id.substr(remote_media_rule_scope.size() + 1U);
            auto const held =
                std::ranges::find(store.policy_rules, renamed.rule_id, &database::PersistentPolicyRule::rule_id);
            auto const needed = held == store.policy_rules.end() ||
                                (rule.action == remote_media_removal_action && held->action != rule.action);
            return (!needed || database::store_policy_rule(store, std::move(renamed))) &&
                   database::delete_policy_rule(store, rule.rule_id);
        });
    }

} // namespace

auto canonical_media_server_name(std::string_view server_name) -> std::string
{
    auto lowered = std::string{server_name};
    std::ranges::transform(lowered, lowered.begin(), [](char character) {
        return character >= 'A' && character <= 'Z' ? static_cast<char>(character - 'A' + 'a') : character;
    });
    if (lowered.starts_with('['))
    {
        auto const close = lowered.find(']');
        if (close == std::string::npos)
        {
            return lowered;
        }
        return ipv6_literal_text(lowered.substr(0U, close + 1U)) +
               port_suffix(std::string_view{lowered}.substr(close + 1U));
    }
    auto host = lowered.substr(0U, lowered.find(':'));
    auto const suffix = port_suffix(std::string_view{lowered}.substr(host.size()));
    // The dot of the DNS root: with and without it, the name is the same host.
    if (host.size() > 1U && host.ends_with('.'))
    {
        host.pop_back();
    }
    return ipv4_text(host).value_or(host) + suffix;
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
    if (!write_rules_under_canonical_names(store))
    {
        return false;
    }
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
    auto settled = std::unordered_set<std::string>{};
    for (auto const& action : store.admin_actions)
    {
        if (action.action == "media.quarantine")
        {
            quarantined_by_admin.insert(action.target);
        }
        else if (action.action == "trust_safety.policy_rule.delete")
        {
            settled.insert(canonical_rule_id(action.target));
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
