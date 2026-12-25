// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/push/PushWaitingLine.hpp"

#include <algorithm>
#include <iterator>
#include <utility>

namespace merovingian::push
{
namespace
{

    [[nodiscard]] auto cost_of(WaitingPushBatch const& batch) noexcept -> std::size_t
    {
        return std::max(batch.bytes, PushWaitingLine::least_batch_cost);
    }

} // namespace

PushWaitingLine::PushWaitingLine(std::size_t capacity) noexcept
    : m_capacity{capacity}
{
}

auto PushWaitingLine::add(WaitingPushBatch batch) -> std::size_t
{
    if (m_closed)
    {
        return 1U;
    }
    auto found = m_by_name.find(batch.sent_by);
    if (found == m_by_name.end())
    {
        m_senders.push_back(Sender{batch.sent_by, {}, 0U});
        try
        {
            found = m_by_name.emplace(batch.sent_by, std::prev(m_senders.end())).first;
        }
        catch (...)
        {
            m_senders.pop_back();
            throw;
        }
    }
    auto const cost = cost_of(batch);
    auto const own = found->second;
    own->batches.push_back(std::move(batch));
    own->cost += cost;
    m_cost += cost;
    ++m_size;

    if (m_cost <= m_capacity)
    {
        return 0U;
    }
    // Only a sender with more waiting than this one loses a batch for it. When that does not make enough room, the new
    // batch is the one that goes.
    auto to_gain = std::size_t{0U};
    for (auto const& sender : m_senders)
    {
        to_gain += sender.cost > own->cost ? sender.cost - own->cost : 0U;
    }
    if (to_gain < m_cost - m_capacity)
    {
        drop_newest(own);
        return 1U;
    }
    auto dropped = std::size_t{0U};
    for (; m_cost > m_capacity; ++dropped)
    {
        drop_newest(std::ranges::max_element(m_senders, {}, &Sender::cost));
    }
    return dropped;
}

auto PushWaitingLine::take(std::function<Verdict(WaitingPushBatch const&)> const& judge)
    -> std::optional<WaitingPushBatch>
{
    for (auto sender = m_senders.begin(); sender != m_senders.end(); ++sender)
    {
        for (auto batch = sender->batches.begin(); batch != sender->batches.end(); ++batch)
        {
            auto const verdict = judge(*batch);
            if (verdict == Verdict::stop)
            {
                return std::nullopt;
            }
            if (verdict == Verdict::pass)
            {
                continue;
            }
            auto const cost = cost_of(*batch);
            auto taken = std::optional<WaitingPushBatch>{std::move(*batch)};
            sender->batches.erase(batch);
            sender->cost -= cost;
            m_cost -= cost;
            --m_size;
            m_senders.splice(m_senders.end(), m_senders, sender);
            erase_if_empty(sender);
            return taken;
        }
    }
    return std::nullopt;
}

auto PushWaitingLine::close() noexcept -> std::size_t
{
    m_closed = true;
    auto const dropped = m_size;
    m_by_name.clear();
    m_senders.clear();
    m_cost = 0U;
    m_size = 0U;
    return dropped;
}

auto PushWaitingLine::size() const noexcept -> std::size_t
{
    return m_size;
}

auto PushWaitingLine::drop_newest(Senders::iterator sender) -> void
{
    auto const cost = cost_of(sender->batches.back());
    sender->batches.pop_back();
    sender->cost -= cost;
    m_cost -= cost;
    --m_size;
    erase_if_empty(sender);
}

auto PushWaitingLine::erase_if_empty(Senders::iterator sender) -> void
{
    if (sender->batches.empty())
    {
        m_by_name.erase(sender->name);
        m_senders.erase(sender);
    }
}

} // namespace merovingian::push
