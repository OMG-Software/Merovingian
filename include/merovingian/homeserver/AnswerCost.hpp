// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <initializer_list>
#include <string_view>

namespace merovingian::homeserver
{

class StateEventRefs;

// What one answer with stored JSON will take at its peak (ADR-0932, ADR-0936). acquire_answer_memory asks for it.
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

} // namespace merovingian::homeserver
