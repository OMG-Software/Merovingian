// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <catch2/catch_test_macros.hpp>

#include <optional>
#include <stdexcept>
#include <utility>

namespace merovingian::tests
{

// What `value` holds; the scenario fails when it holds nothing. clang-tidy does not see that REQUIRE ends a scenario,
// so it takes `*value` after a REQUIRE for unchecked (ADR-0847).
template <typename Value>
[[nodiscard]] auto require_value(std::optional<Value> const& value) -> Value const&
{
    REQUIRE(value.has_value());
    if (!value.has_value())
    {
        throw std::logic_error{"REQUIRE has ended the scenario"};
    }
    return *value;
}

template <typename Value>
[[nodiscard]] auto require_value(std::optional<Value>&& value) -> Value
{
    REQUIRE(value.has_value());
    if (!value.has_value())
    {
        throw std::logic_error{"REQUIRE has ended the scenario"};
    }
    return *std::move(value);
}

} // namespace merovingian::tests
