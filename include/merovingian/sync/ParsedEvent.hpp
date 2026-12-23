// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/canonicaljson/Value.hpp"

#include <optional>
#include <utility>

namespace merovingian::sync
{

// What EventReadBudget::parse answers: the parsed JSON of a stored event, or nothing when the read was refused. The
// value is either its own or one the budget keeps, so it must not outlive the budget.
class ParsedEvent final
{
public:
    // The read was refused.
    ParsedEvent() = default;
    explicit ParsedEvent(canonicaljson::Value value)
        : m_owned{std::move(value)}
    {
    }
    explicit ParsedEvent(canonicaljson::Value const* kept) noexcept
        : m_kept{kept}
    {
    }

    [[nodiscard]] auto has_value() const noexcept -> bool
    {
        return m_kept != nullptr || m_owned.has_value();
    }
    // Only when has_value().
    [[nodiscard]] auto value() const -> canonicaljson::Value const&
    {
        return m_kept != nullptr ? *m_kept : m_owned.value();
    }

private:
    std::optional<canonicaljson::Value> m_owned{};
    canonicaljson::Value const* m_kept{nullptr};
};

} // namespace merovingian::sync
