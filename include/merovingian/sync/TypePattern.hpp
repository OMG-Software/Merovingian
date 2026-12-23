// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace merovingian::sync
{

// The longest event type. Spec: Matrix CS API v1.19, "Size limits": "The length of `type` MUST NOT exceed 255 bytes".
inline constexpr auto max_event_type_bytes = std::size_t{255U};

// The shortest pattern that matches what `pattern` matches, so that a client cannot choose how long one match takes
// (ADR-0922): each run of stars becomes one star, which leaves at most 511 characters. A pattern with more than
// max_event_type_bytes other characters matches no event type, and becomes the empty pattern, which matches none
// either. So a list keeps an entry for it: a `types` list of such patterns alone matches nothing, where an empty list
// would match everything. Every list of patterns that comes from a client passes here once, where it is parsed.
[[nodiscard]] auto normalised_type_pattern(std::string_view pattern) -> std::string;

// Whether `event_type` matches a filter `types` / `not_types` entry.
//
// Spec: Matrix CS API v1.19 § Filtering ("A `*` can be used as a wildcard to match any sequence of
// characters"). `*` may appear anywhere in `pattern`, any number of times, and stands for any run of
// characters, the empty run included. A pattern without `*` is an exact match.
//
// Both arguments are attacker-controlled. The match is iterative: no recursion, no regex, no allocation
// and no backtracking over earlier stars, so no input makes it exponential. With n = event_type.size()
// and m = pattern.size() it does at most O((n + m) * s) character comparisons, where s is the longest
// run between two stars (O(n + m) for a pattern whose runs are short). Pass a pattern of a client through
// normalised_type_pattern first: it bounds m and s.
[[nodiscard]] auto type_pattern_matches(std::string_view pattern, std::string_view event_type) noexcept -> bool;

} // namespace merovingian::sync
