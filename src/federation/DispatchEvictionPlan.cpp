// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/federation/DispatchEvictionPlan.hpp"

#include <algorithm>
#include <limits>
#include <ranges>
#include <tuple>

namespace merovingian::federation
{

auto tried_in_vain(DispatchQueueEntry const& entry, DispatchDestinationRecord const& record) noexcept -> bool
{
    return !record.answered() && (record.failing() || entry.transaction.retry_count > 0U);
}

DispatchEvictionPlan::DispatchEvictionPlan(
    std::deque<DispatchQueueEntry> const& queue,
    std::unordered_map<std::string, DispatchDestinationRecord> const& destinations)
    : queue_{queue}
    , holder_at_(queue.size(), nullptr)
    , taken_(queue.size(), false)
{
    // Static, because a holder keeps a pointer to its record for as long as the plan lives.
    static auto const unknown = DispatchDestinationRecord{};
    for (auto position = std::size_t{0U}; position < queue.size(); ++position)
    {
        auto const& entry = queue[position];
        auto const& destination = entry.transaction.destination;
        // It is there for anything queued. If it were not, the entry would count as an unproven server's.
        auto const known = destinations.find(destination);
        auto const& record = known != destinations.end() ? known->second : unknown;
        if (entry.send && record.proven())
        {
            continue;
        }
        auto& holder = holder_of(destination, record);
        holder_at_[position] = &holder;
        holder.positions.push_back(position);
        auto& first = holder.domain->unproven[record.answered() ? 1U : 0U].first;
        first = std::min(first, position);
        if (tried_in_vain(entry, record))
        {
            tried_in_vain_.push_back(position);
            holder.domain->tried_in_vain.push_back(position);
        }
    }
    for (auto const& [destination, record] : destinations)
    {
        if (record.limited_slots() > 0U)
        {
            std::ignore = holder_of(destination, record);
        }
    }
    for (auto& holder : std::views::values(holders_))
    {
        auto const answered = std::size_t{holder.record->answered() ? 1U : 0U};
        auto& unproven = holder.domain->unproven[answered];
        unproven.slots += holder.slots;
        unproven_slots_[answered] += holder.slots;
        unproven.holders.emplace(rank_of(holder), &holder);
    }
    for (auto& domain : std::views::values(domains_))
    {
        for (auto answered = std::size_t{0U}; answered < unproven_domains_.size(); ++answered)
        {
            unproven_domains_[answered].emplace(rank_of(domain.unproven[answered]), &domain);
        }
    }
}

auto DispatchEvictionPlan::count_admitted(DispatchQueueEntry const& entry, DispatchDestinationRecord const& record)
    -> void
{
    if (entry.send && record.proven())
    {
        return;
    }
    auto const answered = std::size_t{record.answered() ? 1U : 0U};
    auto const slots = entry.slots;
    // The record's own name, because the plan keeps a view of it.
    auto& holder = holder_of(record.state.server_name, record);
    holder.slots = record.limited_slots();
    auto& share = holder.domain->unproven[answered];
    share.slots += slots;
    unproven_slots_[answered] += slots;
    share.holders.emplace(rank_of(holder), &holder);
    unproven_domains_[answered].emplace(rank_of(share), holder.domain);
}

auto DispatchEvictionPlan::holder_of(std::string_view destination, DispatchDestinationRecord const& record) -> Holder&
{
    auto const [found, added] = holders_.try_emplace(destination);
    auto& holder = found->second;
    if (added)
    {
        holder.record = &record;
        holder.domain = &domains_[record.domain];
        // With what is in flight, which cannot be taken but is held.
        holder.slots = record.limited_slots();
    }
    return holder;
}

auto DispatchEvictionPlan::rank_of(Share const& share) -> DomainRank
{
    return {share.slots, std::numeric_limits<std::size_t>::max() - share.first};
}

auto DispatchEvictionPlan::rank_of(Holder const& holder) -> HolderRank
{
    constexpr auto latest = std::numeric_limits<std::uint64_t>::max();
    constexpr auto newest = std::numeric_limits<std::size_t>::max();
    return {holder.slots, !holder.record->proven(), latest - holder.record->state.last_success_ts,
            holder.positions.empty() ? 0U : newest - holder.positions.front()};
}

auto DispatchEvictionPlan::mark_taken(std::size_t position) -> void
{
    taken_[position] = true;
    auto const slots = queue_[position].slots;
    auto& holder = *holder_at_[position];
    auto const answered = std::size_t{holder.record->answered() ? 1U : 0U};
    holder.slots -= std::min(holder.slots, slots);
    auto& share = holder.domain->unproven[answered];
    share.slots -= std::min(share.slots, slots);
    unproven_slots_[answered] -= std::min(unproven_slots_[answered], slots);
}

auto DispatchEvictionPlan::keep(std::vector<std::size_t> const& positions) -> void
{
    for (auto const position : positions)
    {
        taken_[position] = false;
        auto const slots = queue_[position].slots;
        auto& holder = *holder_at_[position];
        auto const answered = std::size_t{holder.record->answered() ? 1U : 0U};
        holder.slots += slots;
        holder.domain->unproven[answered].slots += slots;
        unproven_slots_[answered] += slots;
    }
}

auto DispatchEvictionPlan::take_newest(std::vector<std::size_t>& positions) -> std::optional<std::size_t>
{
    while (!positions.empty())
    {
        auto const position = positions.back();
        positions.pop_back();
        if (!taken_[position])
        {
            mark_taken(position);
            return position;
        }
    }
    return std::nullopt;
}

auto DispatchEvictionPlan::take_from(Share& share) -> std::optional<std::size_t>
{
    while (!share.holders.empty())
    {
        auto const [rank, holder] = share.holders.top();
        share.holders.pop();
        if (auto const now = rank_of(*holder); now < rank)
        {
            share.holders.emplace(now, holder);
            continue;
        }
        if (auto const position = take_newest(holder->positions); position.has_value())
        {
            share.holders.emplace(rank_of(*holder), holder);
            return position;
        }
    }
    return std::nullopt;
}

auto DispatchEvictionPlan::take_unproven_of(bool answered, std::size_t least_held) -> std::optional<std::size_t>
{
    auto const group = std::size_t{answered ? 1U : 0U};
    auto& domains = unproven_domains_[group];
    while (!domains.empty())
    {
        auto const [rank, domain] = domains.top();
        domains.pop();
        auto& share = domain->unproven[group];
        if (auto const now = rank_of(share); now < rank)
        {
            domains.emplace(now, domain);
            continue;
        }
        if (share.slots < least_held)
        {
            domains.emplace(rank, domain);
            return std::nullopt; // it is the largest
        }
        if (auto const position = take_from(share); position.has_value())
        {
            domains.emplace(rank_of(share), domain);
            return position;
        }
    }
    return std::nullopt;
}

auto DispatchEvictionPlan::take_tried_in_vain() -> std::optional<std::size_t>
{
    return take_newest(tried_in_vain_);
}

auto DispatchEvictionPlan::take_tried_in_vain(std::string_view domain) -> std::optional<std::size_t>
{
    auto const found = domains_.find(domain);
    return found == domains_.end() ? std::nullopt : take_newest(found->second.tried_in_vain);
}

auto DispatchEvictionPlan::take_unproven() -> std::optional<std::size_t>
{
    auto const answered = unproven_slots_[1U] > unproven_slots_[0U];
    auto const position = take_unproven_of(answered, 0U);
    return position.has_value() ? position : take_unproven_of(!answered, 0U);
}

auto DispatchEvictionPlan::take_unproven_surplus(std::size_t newcomer_slots) -> std::optional<std::size_t>
{
    // Not from the smaller group, which would lose its half of the share to any number of names of the other. And not
    // from a domain that holds no more than the newcomer will, or new domains could push out each other's for ever.
    return take_unproven_of(unproven_slots_[1U] > unproven_slots_[0U], newcomer_slots + 1U);
}

auto DispatchEvictionPlan::take_unproven(std::string_view domain, bool for_answered) -> std::optional<std::size_t>
{
    auto const found = domains_.find(domain);
    if (found == domains_.end())
    {
        return std::nullopt;
    }
    auto& shares = found->second.unproven;
    if (!for_answered)
    {
        return take_from(shares[0U]);
    }
    auto const larger = std::size_t{shares[1U].slots > shares[0U].slots ? 1U : 0U};
    auto const position = take_from(shares[larger]);
    return position.has_value() ? position : take_from(shares[1U - larger]);
}

auto DispatchEvictionPlan::taken() const -> std::vector<std::size_t>
{
    auto positions = std::vector<std::size_t>{};
    for (auto position = std::size_t{0U}; position < taken_.size(); ++position)
    {
        if (taken_[position])
        {
            positions.push_back(position);
        }
    }
    return positions;
}

} // namespace merovingian::federation
