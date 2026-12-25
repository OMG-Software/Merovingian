// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <compare>
#include <string>

namespace merovingian::federation
{

// The room and the user of a membership event in a queued transaction: what an invite asks for, or what a `/send` ends
// (ADR-0945).
struct DispatchMembership final
{
    std::string room_id{};
    std::string user_id{};

    [[nodiscard]] auto operator<=>(DispatchMembership const&) const = default;
};

} // namespace merovingian::federation
