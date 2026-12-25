// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/ParseMemory.hpp"
#include "merovingian/canonicaljson/Value.hpp"

namespace merovingian::canonicaljson
{

struct ParseResult final
{
    ParseResult() = default;
    ParseResult(ParseMemory tree_memory, Value tree, ParseError parse_error) noexcept;
    ParseResult(ParseResult&& other) noexcept = default;
    // Frees the old tree first, then gives its memory back, and then takes over the other's. Memberwise assignment
    // would let others have the memory while the old tree still takes it.
    auto operator=(ParseResult&& other) noexcept -> ParseResult&;
    ParseResult(ParseResult const&) = delete;
    auto operator=(ParseResult const&) -> ParseResult& = delete;
    ~ParseResult() = default;

    // Declared before the tree, so destroyed after it: a large tree is free memory by the time this gives it back. If
    // the tree is moved out, this has to go with it.
    ParseMemory memory{};
    Value value{};
    ParseError error{ParseError::none};
};

} // namespace merovingian::canonicaljson
