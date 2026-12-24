// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/core/ParseMemoryPermit.hpp"
#include "merovingian/homeserver/LocalHttpResponse.hpp"

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <memory>
#include <string>
#include <string_view>

namespace merovingian::homeserver
{

class StateEventRefs;

// The memory of an answer that carries stored JSON, and the leave to take it (ADR-0932, ADR-0936). An answer asks once,
// for all the stored JSON it carries: a second permit could be refused because of the first.

using AnswerPermit = std::shared_ptr<core::ParseMemoryPermit>; // SHARED_PTR: reviewed — LocalHttpResponse

// What one answer will take at its peak.
class AnswerCost final
{
public:
    // A stored document that is copied while `runtime.mutex` is held, with the names it has in the answer (its type or
    // its IDs): the copy, the JSON made of it and the body. `json` is stored JSON, so what it needs is escaped already.
    auto add_copied(std::string_view json, std::initializer_list<std::string_view> names) -> void;
    // Events that append_state_events writes: the JSON made of them, and the body.
    auto add_state_events(StateEventRefs const& refs) -> void;

    // A part whose JSON is finished: that text, and the body.
    auto add_text(std::uint64_t text_bytes) -> void;

    [[nodiscard]] auto bytes() const noexcept -> std::uint64_t;
    // The size to expect of these parts in the body. Reserved, the body does not grow by copying itself.
    [[nodiscard]] auto body_bytes() const noexcept -> std::uint64_t;

private:
    std::uint64_t m_bytes{0U};
    std::uint64_t m_body_bytes{0U};
};

// How many answers that need a permit one user may have in progress. An answer keeps its share until it is written, and
// a peer may read slowly, so without this one user could hold the whole budget. It is a count and not a share of the
// bytes, for one honest first sync can need most of them (ADR-0937).
inline constexpr std::size_t max_costly_answers_per_user = 2U;

// Of those, how many may cost more than `large_answer_cost`: two backups at the limit would leave nothing for others.
inline constexpr std::size_t max_large_answers_per_user = 1U;
inline constexpr std::uint64_t large_answer_cost = 64U * 1024U * 1024U;

// Leave for `user_id` to receive an answer that takes `cost`; null when the answers of others hold that memory now, or
// the user has as many in progress as one may have.
[[nodiscard]] auto acquire_answer_memory(std::string_view user_id, AnswerCost const& cost) -> AnswerPermit;

// To be called when `body` is made and nothing else of the answer is left. The answer then holds its body alone, and a
// peer that reads it slowly keeps no more than that from others. `memory` is null for an answer that never asked.
auto keep_memory_of_body(AnswerPermit const& memory, std::string const& body) noexcept -> void;

// The answer to a request that acquire_answer_memory turned away. Nothing has changed, so it can be sent again.
[[nodiscard]] auto answer_memory_refusal() -> LocalHttpResponse;

} // namespace merovingian::homeserver
