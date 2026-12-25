// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/canonicaljson/ParseResult.hpp"

#include <utility>

namespace merovingian::canonicaljson
{

ParseResult::ParseResult(ParseMemory tree_memory, Value tree, ParseError parse_error) noexcept
    : memory{std::move(tree_memory)}
    , value{std::move(tree)}
    , error{parse_error}
{
}

auto ParseResult::operator=(ParseResult&& other) noexcept -> ParseResult&
{
    if (this == &other)
    {
        return *this;
    }
    value = Value{};
    memory = std::move(other.memory);
    value = std::move(other.value);
    error = other.error;
    return *this;
}

} // namespace merovingian::canonicaljson
