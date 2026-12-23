// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/ParseResult.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string_view>

namespace merovingian::canonicaljson
{

// Maximum number of members a single JSON object may contain. Enforced during
// parsing as a defense-in-depth cap alongside the O(n) duplicate-key check:
// an unauthenticated body of unique keys (e.g. to /login or /register)
// previously drove an O(n^2) duplicate-key scan into billions of
// comparisons. `max_body_bytes` (http/RequestLimits.hpp) is 1 MiB; the
// smallest possible object member encoding (`"":0,`) is 5 bytes, so a body
// filled edge-to-edge with members tops out around 200,000 of them. 65536
// (2^16) sits far below that pathological ceiling while remaining far above
// any legitimate Matrix payload this server parses — state event content,
// /keys/query responses, and filter definitions are all orders of magnitude
// smaller in practice.
inline constexpr auto max_object_members = std::size_t{65536U};

// The most values a document of `input_bytes` may hold (ADR-0908). A container is one value and so is each object key.
// A value takes at least two bytes, so nothing up to 16 MiB can reach 2^23: no transaction, no recovery answer and no
// client body is ever refused for its number of values, whatever its events hold. Above that the limit follows the
// size. A lower limit would let one user make a room unjoinable with a few events that are valid but dense.
[[nodiscard]] constexpr auto max_values_for(std::size_t input_bytes) noexcept -> std::size_t
{
    return std::max(std::size_t{1U} << 23U, input_bytes / 8U);
}

// The most memory a parse takes at its peak, the caller's text included (ADR-0910, measured there). The text exists
// three times: at the caller, in the copy yyjson makes, and in the strings of the tree. The rest goes by the number of
// values: 16 bytes each in yyjson's document, 40 to 48 in the tree, and what the allocator adds to a string or a list.
// The worst shape, an object whose keys and values are 24 characters long, needs 82.
[[nodiscard]] constexpr auto parse_cost_bytes(std::size_t input_bytes, std::size_t values) noexcept -> std::uint64_t
{
    return std::uint64_t{3U} * input_bytes + std::uint64_t{88U} * values;
}

[[nodiscard]] auto parse_error_name(ParseError error) noexcept -> char const*;
// core::utf8_is_valid under its older name: well-formed UTF-8, no overlong form, surrogate or code point past U+10FFFF.
[[nodiscard]] auto utf8_is_valid(std::string_view value) noexcept -> bool;
// Every parse function refuses a document of more than max_values_for(input.size()) values as too_many_values, before
// it allocates anything for it. A caller that expects a small document may pass a lower `max_values`; a higher one
// changes nothing.
//
// A document that takes much memory (more than core::unmetered_parse_cost by parse_cost_bytes) also needs its share of
// core::ParseMemoryGate, and is refused as memory_unavailable while others hold it: a TEMPORARY error, never the fault
// of the document. The ParseResult holds that share, and gives the memory of a large tree back to the operating system,
// until it is destroyed.
//
// Canonical JSON parser: rejects floating-point/exponent numbers per Matrix v1.19.
[[nodiscard]] auto parse_lossless(std::string_view input,
                                  std::size_t max_values = std::numeric_limits<std::size_t>::max()) -> ParseResult;
// parse_lossless, except that a number it would refuse for being a float or out of range is kept as a RawNumber
// with the bytes it arrived with. For rebuilding bytes someone else signed (ADR-0398); never for what is hashed.
[[nodiscard]] auto parse_preserving_numbers(
    std::string_view input, std::size_t max_values = std::numeric_limits<std::size_t>::max()) -> ParseResult;
// General JSON parser: accepts doubles/exponents while still enforcing depth,
// UTF-8, and duplicate-key constraints. Use for non-signing payloads such as
// account data and room tags.
[[nodiscard]] auto parse_json(std::string_view input,
                              std::size_t max_values = std::numeric_limits<std::size_t>::max()) -> ParseResult;

} // namespace merovingian::canonicaljson
