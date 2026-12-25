// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/RelationKind.hpp"

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

namespace merovingian::database
{

// Stands for a `rel_type` or an event type in RowRelation, so that a filter on them reads no event. Two texts can have
// the same tag, and a sender can look for one that does: whoever returns the event compares the text itself.
[[nodiscard]] inline auto relation_text_tag(std::string_view text) noexcept -> std::uint32_t
{
    return static_cast<std::uint32_t>(std::hash<std::string_view>{}(text));
}

// How a stored event relates to another: what its `content."m.relates_to"` says, kept so that no reader has to parse
// the event for it (ADR-0990).
struct RowRelation final
{
    // The `event_id` it names, 1 to 255 bytes of text that its sender chose.
    std::string target{};
    RelationKind kind{RelationKind::other};
    // The tags of its `rel_type` and of its `type`, each of the empty text when it has none.
    std::uint32_t rel_type_tag{0U};
    std::uint32_t event_type_tag{0U};

    [[nodiscard]] auto operator==(RowRelation const&) const noexcept -> bool = default;
};

} // namespace merovingian::database
