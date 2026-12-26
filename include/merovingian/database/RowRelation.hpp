// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/crypto/GenericHash.hpp"
#include "merovingian/database/RelationKind.hpp"

#include <optional>
#include <string>
#include <string_view>

namespace merovingian::database
{

// Stands for a `rel_type` or an event type in RowRelation, so that a filter on them reads no event. A cryptographic
// digest, because senders choose the texts: one who found two with the same tag could fill a page with events that are
// not asked for, and lead a recursive walk through them. Absent when libsodium fails.
using RelationTag = std::optional<crypto::Digest128>;

[[nodiscard]] inline auto relation_text_tag(std::string_view text) -> RelationTag
{
    return crypto::digest_128(text);
}

// Whether a filter that asks for `wanted` takes an event with the tag `held`. A tag that could not be made says nothing
// of its text, so it matches no other, not even another absent one: never compare two tags with `==` for a filter.
[[nodiscard]] constexpr auto relation_tag_matches(RelationTag const& held, RelationTag const& wanted) noexcept -> bool
{
    return held.has_value() && wanted.has_value() && *held == *wanted;
}

// How a stored event relates to another: what its `content."m.relates_to"` says, kept so that no reader has to parse
// the event for it (ADR-0990).
struct RowRelation final
{
    // The `event_id` it names, 1 to 255 bytes of text that its sender chose.
    std::string target{};
    RelationKind kind{RelationKind::other};
    // The tags of its `rel_type` and of its `type`, each of the empty text when it has none.
    RelationTag rel_type_tag{};
    RelationTag event_type_tag{};

    [[nodiscard]] friend auto operator==(RowRelation const&, RowRelation const&) noexcept -> bool = default;
};

} // namespace merovingian::database
