// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string_view>

namespace merovingian::http
{

// What response_write_allowance counts with in production (homeserver::HttpServeTuning).
inline constexpr auto default_response_write_grace = std::chrono::milliseconds{60000};
inline constexpr auto default_response_min_bytes_per_second = std::uint64_t{128U * 1024U};

// How long the peer has to take a response whose body is in memory, from its first byte to its last. A peer that takes
// nothing is given up sooner (HttpServeTuning), but one that takes a few bytes now and then is not, and could keep a
// large body, and the memory other users' answers wait for, for hours (ADR-0937). A link of 1 Mbit/s has
// time enough for a body of 160 MB, more than the state of four rooms with 50,000 members each.
[[nodiscard]] constexpr auto response_write_allowance(
    std::uint64_t body_bytes, std::chrono::milliseconds grace = default_response_write_grace,
    std::uint64_t min_bytes_per_second = default_response_min_bytes_per_second) noexcept -> std::chrono::milliseconds
{
    return grace + std::chrono::seconds{body_bytes / min_bytes_per_second};
}

// The most one write is given. A TLS write takes all it was given or nothing, so with a large body in one write no
// progress would show, and the deadline would not be looked at, before the whole of it was taken.
inline constexpr std::size_t response_write_piece_bytes = 64U * 1024U;

// Sends one piece and returns how much of it was taken, 0 or less when the connection is lost or takes none now.
using PieceWriter = std::function<std::ptrdiff_t(std::string_view)>;

// Writes `data` in pieces until all of it is taken. False when a write fails, or when `expired` answers true before
// one: the caller then closes the connection.
[[nodiscard]] auto write_in_pieces(std::string_view data, PieceWriter const& write,
                                   std::function<bool()> const& expired) -> bool;

} // namespace merovingian::http
