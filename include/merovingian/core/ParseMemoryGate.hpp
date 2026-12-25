// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/core/ParseMemoryPermit.hpp"

#include <cstdint>
#include <mutex>
#include <optional>

namespace merovingian::core
{

// A document that takes no more memory than this needs no permit, so whoever fills the budget cannot hold up ordinary
// traffic (ADR-0910). All 32 request threads together stay at 512 MiB with documents just below it.
inline constexpr auto unmetered_parse_cost = std::uint64_t{16U * 1024U * 1024U};

// The memory the costly documents of this process may take together: what one 64 MiB send_join answer with as many
// values as the parser accepts takes at its peak. Main and its federation worker each have this budget, on a host with
// 4 GiB (ADR-0910 has the sum).
inline constexpr auto parse_memory_budget = std::uint64_t{896U * 1024U * 1024U};

// The same two values for the answers that carry a user's stored data (ADR-0932). The threshold is lower because more
// threads write answers: the 32 request and 128 sync threads together stay at 320 MiB with answers just below it. The
// budget bounds a flood of answers by itself; the sum of all budgets is over 4 GiB (ADR-0932 has the table).
inline constexpr auto unmetered_answer_cost = std::uint64_t{2U * 1024U * 1024U};
inline constexpr auto answer_memory_budget = std::uint64_t{384U * 1024U * 1024U};

// An answer that costs more than the first value, as one with a large key backup does, has a budget of its own. It
// would need most of the shared one, so any small answer read slowly would keep it out, and it all others. A larger one
// than its budget, as a backup at the 256 MiB that a user may store, is admitted when no other of its kind is held.
inline constexpr auto max_shared_answer_cost = std::uint64_t{256U * 1024U * 1024U};
inline constexpr auto large_answer_memory_budget = std::uint64_t{512U * 1024U * 1024U};

// Bounds the memory of the costly JSON documents a process holds at once, those it parses and, in two other gates,
// those it answers with. A few bytes of JSON can take many times
// their size as a tree, so it counts the memory a document will take and not its bytes.
//
// Admission is decided at the door and never waits, so no thread is parked behind a holder. Thread-safe.
class ParseMemoryGate final
{
public:
    // A document that costs `unmetered_bytes` or less needs no permit.
    explicit ParseMemoryGate(std::uint64_t budget_bytes, std::uint64_t unmetered_bytes = unmetered_parse_cost) noexcept;

    ParseMemoryGate(ParseMemoryGate const&) = delete;
    auto operator=(ParseMemoryGate const&) -> ParseMemoryGate& = delete;
    ParseMemoryGate(ParseMemoryGate&&) = delete;
    auto operator=(ParseMemoryGate&&) -> ParseMemoryGate& = delete;
    ~ParseMemoryGate() = default;

    // The gate the parser uses, with parse_memory_budget. It belongs to the process, as the memory it protects does.
    [[nodiscard]] static auto process_wide() -> ParseMemoryGate&;

    // The gate for answers that carry a user's stored data, with answer_memory_budget (ADR-0932). Apart from the
    // parser's, so that neither kind of document can use up the other's memory.
    [[nodiscard]] static auto for_answers() -> ParseMemoryGate&;

    // The gate for those of them that cost more than max_shared_answer_cost, with large_answer_memory_budget.
    [[nodiscard]] static auto for_large_answers() -> ParseMemoryGate&;

    // Leave to take `cost_bytes` of memory for one document; nullopt when it does not fit beside what is held. A
    // document that costs more than the whole budget is admitted when nothing is held: a limit on what may be sent is
    // the parser's to set, and this gate must not add a second, lower one.
    [[nodiscard]] auto try_acquire(std::uint64_t cost_bytes) -> std::optional<ParseMemoryPermit>;

    // How often a gate has refused the calling thread, ever. A caller that sees only the outcome of work with many
    // parses in it compares this before and after: if it grew, a failure may be this server's shortage and not the
    // document's fault, so the answer is a temporary one and nobody is charged.
    [[nodiscard]] static auto refusals_on_this_thread() noexcept -> std::uint64_t;

    // The bytes all permits hold now.
    [[nodiscard]] auto held_bytes() const -> std::uint64_t;

private:
    friend class ParseMemoryPermit;
    auto release(std::uint64_t bytes) noexcept -> void;

    mutable std::mutex m_mutex{};
    std::uint64_t m_budget;
    std::uint64_t m_unmetered;
    std::uint64_t m_held{0U};
};

} // namespace merovingian::core
