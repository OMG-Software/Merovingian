// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/push/PushEvaluationBudget.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>

namespace merovingian::homeserver
{

// What judging one event for all of its recipients may cost under runtime.mutex, by what the recipients stored
// (ADR-0979). Each recipient has a share of their own that ordinary use stays within, whoever else is in the room, and
// what one needs beyond it comes from a pool that all of them share. So one member who stored much cannot take away
// another's rules, and many of them cannot add up.
class PushFanoutBudget final
{
public:
    // Push rules and ignore list, in bytes of account data. Rules that a client changed once take about 8 KiB, because
    // the defaults are stored with them. The pool pays for one recipient whose rows are as large as rows can be.
    static constexpr std::size_t own_rule_bytes{16U * 1024U};
    static constexpr std::size_t shared_rule_bytes{512U * 1024U};
    // The recipient's member event in the room, for their name there. An ordinary one is well under 1 KiB.
    static constexpr std::size_t own_member_event_bytes{4U * 1024U};
    static constexpr std::size_t shared_member_event_bytes{256U * 1024U};
    // Matcher steps (ADR-0343). The own share finds a name of 15 characters in the longest text that is searched, and
    // a name and some fifty keywords in a message of 500. The pool pays for four evaluations at their limit.
    static constexpr std::uint64_t own_glob_steps{std::uint64_t{1U} << 16U};
    static constexpr std::uint64_t shared_glob_steps{std::uint64_t{1U} << 23U};

    // Whether `bytes` of a recipient's rules may be parsed, which are then paid for.
    [[nodiscard]] auto pay_for_rules(std::size_t bytes) noexcept -> bool
    {
        return pay(bytes, own_rule_bytes, m_rule_bytes);
    }

    // The same for their member event.
    [[nodiscard]] auto pay_for_member_event(std::size_t bytes) noexcept -> bool
    {
        return pay(bytes, own_member_event_bytes, m_member_event_bytes);
    }

    // What the next recipient's evaluation may spend. Give it to settle() afterwards.
    [[nodiscard]] auto evaluation() const noexcept -> push::PushEvaluationBudget
    {
        auto budget = push::PushEvaluationBudget{};
        budget.remaining = std::min(budget.remaining, own_glob_steps + m_glob_steps);
        return budget;
    }

    auto settle(push::PushEvaluationBudget const& evaluated) noexcept -> void
    {
        if (evaluated.spent > own_glob_steps)
        {
            m_glob_steps -= std::min(m_glob_steps, evaluated.spent - own_glob_steps);
        }
    }

private:
    [[nodiscard]] static auto pay(std::size_t bytes, std::size_t own, std::size_t& pool) noexcept -> bool
    {
        if (bytes <= own)
        {
            return true;
        }
        auto const beyond = bytes - own;
        if (beyond > pool)
        {
            return false;
        }
        pool -= beyond;
        return true;
    }

    std::size_t m_rule_bytes{shared_rule_bytes};
    std::size_t m_member_event_bytes{shared_member_event_bytes};
    std::uint64_t m_glob_steps{shared_glob_steps};
};

} // namespace merovingian::homeserver
