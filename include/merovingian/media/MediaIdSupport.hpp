// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <string_view>

namespace merovingian::media
{

// The specification gives a media ID no length limit. This one is ours: the same 255 bytes as the other Matrix
// identifiers, because the ID of another server's media becomes part of stored rows (ADR-0940).
inline constexpr std::size_t max_media_id_bytes = 255U;

// No path separator, no "..", no space, and not empty (#443). On its own this is for rows already stored
// and for an administrator's actions on them.
[[nodiscard]] constexpr auto media_id_has_safe_characters(std::string_view media_id) noexcept -> bool
{
    return !media_id.empty() && media_id.find('/') == std::string_view::npos &&
           media_id.find("..") == std::string_view::npos && media_id.find(' ') == std::string_view::npos;
}

// Whether a media ID that a request or a peer names may be used.
[[nodiscard]] constexpr auto media_id_is_safe(std::string_view media_id) noexcept -> bool
{
    return media_id.size() <= max_media_id_bytes && media_id_has_safe_characters(media_id);
}

} // namespace merovingian::media
