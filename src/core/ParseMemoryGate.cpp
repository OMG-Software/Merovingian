// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/core/ParseMemoryGate.hpp"

namespace merovingian::core
{
namespace
{

    thread_local auto thread_refusals = std::uint64_t{0U};

} // namespace

ParseMemoryGate::ParseMemoryGate(std::uint64_t budget_bytes, std::uint64_t unmetered_bytes) noexcept
    : m_budget{budget_bytes}
    , m_unmetered{unmetered_bytes}
{
}

auto ParseMemoryGate::process_wide() -> ParseMemoryGate&
{
    static auto gate = ParseMemoryGate{parse_memory_budget};
    return gate;
}

auto ParseMemoryGate::for_answers() -> ParseMemoryGate&
{
    static auto gate = ParseMemoryGate{answer_memory_budget, unmetered_answer_cost};
    return gate;
}

auto ParseMemoryGate::for_large_answers() -> ParseMemoryGate&
{
    static auto gate = ParseMemoryGate{large_answer_memory_budget, unmetered_answer_cost};
    return gate;
}

auto ParseMemoryGate::try_acquire(std::uint64_t cost_bytes) -> std::optional<ParseMemoryPermit>
{
    if (cost_bytes <= m_unmetered)
    {
        return ParseMemoryPermit{*this, 0U};
    }
    auto const lock = std::lock_guard{m_mutex};
    // Written so that no sum can overflow. What is held can exceed the budget, by one document admitted alone.
    auto const fits = cost_bytes <= m_budget && m_held <= m_budget - cost_bytes;
    if (m_held != 0U && !fits)
    {
        ++thread_refusals;
        return std::nullopt;
    }
    m_held += cost_bytes;
    return ParseMemoryPermit{*this, cost_bytes};
}

auto ParseMemoryGate::refusals_on_this_thread() noexcept -> std::uint64_t
{
    return thread_refusals;
}

auto ParseMemoryGate::held_bytes() const -> std::uint64_t
{
    auto const lock = std::lock_guard{m_mutex};
    return m_held;
}

auto ParseMemoryGate::release(std::uint64_t bytes) noexcept -> void
{
    auto const lock = std::lock_guard{m_mutex};
    m_held -= bytes;
}

} // namespace merovingian::core
