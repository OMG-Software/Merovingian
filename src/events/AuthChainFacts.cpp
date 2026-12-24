// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/events/AuthChainFacts.hpp"

#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/events/AuthEventIndexes.hpp"
#include "merovingian/events/Authorization.hpp"
#include "merovingian/events/IndexedAuthEvent.hpp"
#include "merovingian/events/StateKeyHash.hpp"

#include <algorithm>
#include <cstddef>
#include <optional>
#include <set>
#include <span>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>

namespace merovingian::events
{

namespace
{

    // The events auth_chain_has looks at. It reads no event, only which others each names, so this is far more than
    // AuthChainEvents allows and still costs little.
    constexpr auto max_named_events = std::size_t{10'000U};

    [[nodiscard]] auto create_key() -> StateKey
    {
        return {"m.room.create", ""};
    }

    [[nodiscard]] auto auth_event_ids_of(canonicaljson::Value const& event) -> std::vector<std::string>
    {
        auto ids = std::vector<std::string>{};
        auto const* object = std::get_if<canonicaljson::Object>(&event.storage());
        if (object == nullptr)
        {
            return ids;
        }
        for (auto const& member : *object)
        {
            auto const* entries =
                member.key == "auth_events" ? std::get_if<canonicaljson::Array>(&member.value->storage()) : nullptr;
            if (entries == nullptr)
            {
                continue;
            }
            for (auto const& entry : *entries)
            {
                if (auto const* id = std::get_if<std::string>(&entry.storage()); id != nullptr)
                {
                    ids.push_back(*id);
                }
            }
        }
        return ids;
    }

    // What is held, with the facts taken so far in place of what they replace.
    class RunningState final
    {
    public:
        explicit RunningState(HeldStateFn const& held)
            : m_held{held}
        {
        }

        [[nodiscard]] auto find(StateKey const& key) -> std::optional<std::string> const&
        {
            auto found = m_values.find(key);
            if (found == m_values.end())
            {
                found = m_values.emplace(key, m_held(key)).first;
            }
            return found->second;
        }

        auto replace(StateKey const& key, std::string event_id) -> void
        {
            m_values.insert_or_assign(key, std::move(event_id));
        }

    private:
        HeldStateFn const& m_held;
        std::unordered_map<StateKey, std::optional<std::string>, StateKeyHash> m_values{};
    };

    // Whether the auth rules allow the event on `state`. No when an event they need is not at hand.
    [[nodiscard]] auto allowed_on(StateEventReference const& event, RunningState& state, AuthChainEvents& events,
                                  rooms::RoomVersionPolicy const& policy) -> bool
    {
        auto complete = true;
        auto const slot = [&](StateKey const& key) -> IndexedAuthEvent const* {
            auto const& held = state.find(key);
            auto const* index = held.has_value() ? events.index(*held) : nullptr;
            complete = complete && held.has_value() == (index != nullptr);
            return index;
        };
        auto indexes = AuthEventIndexes{};
        indexes.create = slot(create_key());
        auto const create_id = state.find(create_key()).value_or(std::string{});
        indexes.create_event_id = create_id;
        indexes.power_levels = slot({"m.room.power_levels", ""});
        indexes.sender_member = slot({"m.room.member", event.sender});
        if (event.key.event_type == "m.room.member")
        {
            indexes.target_member = slot(event.key);
            indexes.join_rules = slot({"m.room.join_rules", ""});
            if (auto const token = third_party_invite_token(event.event_json); !token.empty())
            {
                indexes.third_party_invite = slot({"m.room.third_party_invite", token});
            }
            if (auto const user = join_authorising_user(event.event_json); !user.empty())
            {
                indexes.authorising_user_member = slot({"m.room.member", user});
            }
        }
        return complete && authorize_event_against_auth_indexes(event.event_json, policy, indexes).allowed;
    }

    // The chain's memberships and power levels with the auth events each names, without what lies below an event that
    // is held. Another key's events are only walked through.
    using Chain = std::unordered_map<std::string, std::vector<std::string>>;
    [[nodiscard]] auto collect_chain(std::vector<std::string> const& auth_event_ids, RunningState& state,
                                     AuthChainEvents& events) -> Chain
    {
        // What is held is read before the chain it is compared with, so that a long chain cannot take its place.
        auto const read_held = [&](StateKey const& key) {
            if (auto const& held = state.find(key); held.has_value())
            {
                std::ignore = events.find(*held);
            }
        };
        read_held(create_key());
        read_held({"m.room.power_levels", ""});
        read_held({"m.room.join_rules", ""});
        auto chain = Chain{};
        auto queue = auth_event_ids;
        auto seen = std::unordered_set<std::string>{queue.begin(), queue.end()};
        for (auto next = std::size_t{0U}; next < queue.size(); ++next)
        {
            auto const id = queue[next];
            auto const* event = events.find(id);
            if (event == nullptr || (names_what_it_replaces(event->key) && state.find(event->key) == id))
            {
                continue;
            }
            if (names_what_it_replaces(event->key))
            {
                read_held(event->key);
            }
            auto parents = auth_event_ids_of(event->event_json);
            for (auto const& parent : parents)
            {
                if (seen.insert(parent).second)
                {
                    queue.push_back(parent);
                }
            }
            chain.emplace(id, std::move(parents));
        }
        return chain;
    }

    // The chain's events, each after its own auth events; where those leave a choice, by ID.
    [[nodiscard]] auto in_auth_order(Chain const& chain) -> std::vector<std::string>
    {
        auto ready = std::set<std::string>{};
        auto waiting_for = std::unordered_map<std::string, std::size_t>{};
        auto children = std::unordered_map<std::string, std::vector<std::string>>{};
        for (auto const& [id, parents] : chain)
        {
            auto in_chain = std::unordered_set<std::string>{parents.begin(), parents.end()};
            std::erase_if(in_chain, [&chain](std::string const& parent) {
                return !chain.contains(parent);
            });
            waiting_for.emplace(id, in_chain.size());
            for (auto const& parent : in_chain)
            {
                children[parent].push_back(id);
            }
            if (in_chain.empty())
            {
                ready.insert(id);
            }
        }
        auto ordered = std::vector<std::string>{};
        ordered.reserve(chain.size());
        while (!ready.empty())
        {
            auto id = std::move(ready.extract(ready.begin()).value());
            for (auto const& child : children[id])
            {
                if (--waiting_for.at(child) == 0U)
                {
                    ready.insert(child);
                }
            }
            ordered.push_back(std::move(id));
        }
        return ordered;
    }

} // namespace

auto names_what_it_replaces(StateKey const& key) -> bool
{
    return key.event_type == "m.room.member" || (key.event_type == "m.room.power_levels" && key.state_key.empty());
}

auto newer_facts_of_auth_chain(std::vector<std::string> const& auth_event_ids, HeldStateFn const& held,
                               AuthChainEvents& events, rooms::RoomVersionPolicy const& policy)
    -> std::vector<AuthChainFact>
{
    auto state = RunningState{held};
    auto const chain = collect_chain(auth_event_ids, state, events);
    auto facts = std::vector<AuthChainFact>{};
    // For each key, the event the state has and the chain's line of events for the key above it.
    auto lines = std::unordered_map<StateKey, std::unordered_set<std::string>, StateKeyHash>{};
    for (auto const& id : in_auth_order(chain))
    {
        auto const* event = events.find(id);
        if (event == nullptr || event->rejected || !names_what_it_replaces(event->key))
        {
            continue;
        }
        auto& line = lines[event->key];
        if (auto const current = state.find(event->key); current.has_value())
        {
            line.insert(*current);
            if (std::ranges::none_of(chain.at(id), [&line](std::string const& parent) {
                    return line.contains(parent);
                }))
            {
                continue;
            }
            line.insert(id);
        }
        if (!allowed_on(*event, state, events, policy))
        {
            continue;
        }
        line = {id};
        state.replace(event->key, id);
        std::erase_if(facts, [event](AuthChainFact const& fact) {
            return fact.key == event->key;
        });
        facts.push_back({event->key, id});
    }
    return facts;
}

auto auth_chain_has(std::span<std::string const> auth_event_ids, std::string_view ancestor,
                    AuthEventIdsFn const& named_by) -> std::optional<bool>
{
    auto queue = std::vector<std::string_view>{};
    auto seen = std::unordered_set<std::string_view>{};
    auto named = auth_event_ids;
    for (auto next = std::size_t{0U};; ++next)
    {
        for (auto const& id : named)
        {
            if (id == ancestor)
            {
                return true;
            }
            if (seen.insert(id).second)
            {
                queue.push_back(id);
            }
        }
        if (seen.size() > max_named_events)
        {
            return std::nullopt;
        }
        if (next == queue.size())
        {
            return false;
        }
        named = named_by(queue[next]);
    }
}

} // namespace merovingian::events
