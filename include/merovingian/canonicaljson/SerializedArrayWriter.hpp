// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/canonicaljson/SerializedJson.hpp"

#include <cstddef>
#include <string>

namespace merovingian::canonicaljson
{

class Value;

// Writes one JSON array for a response, element by element. The caller frees each element after its append, so a long
// array costs its text and one tree, never the trees of all its elements (security audit M-08, ADR-0909).
class SerializedArrayWriter final
{
public:
    // `reserve_bytes` is the size the caller expects of the whole array. Without it the text grows by doubling, which
    // costs up to three times its size for a moment.
    explicit SerializedArrayWriter(std::size_t reserve_bytes = 0U);

    SerializedArrayWriter(SerializedArrayWriter const&) = delete;
    SerializedArrayWriter(SerializedArrayWriter&&) = delete;
    auto operator=(SerializedArrayWriter const&) -> SerializedArrayWriter& = delete;
    auto operator=(SerializedArrayWriter&&) -> SerializedArrayWriter& = delete;
    ~SerializedArrayWriter() = default;

    // Adds `element`, or returns false and adds nothing if serialize_response refuses it.
    [[nodiscard]] auto append(Value const& element) -> bool;

    // How many elements the array holds.
    [[nodiscard]] auto size() const noexcept -> std::size_t;

    // The array. The writer is empty afterwards.
    [[nodiscard]] auto finish() -> SerializedJson;

private:
    // The array without its closing bracket, or nothing while it has no element.
    std::string m_text{};
    std::size_t m_size{0U};
};

} // namespace merovingian::canonicaljson
