// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/canonicaljson/SerializedArrayWriter.hpp"

#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/canonicaljson/Value.hpp"

#include <utility>

namespace merovingian::canonicaljson
{

SerializedArrayWriter::SerializedArrayWriter(std::size_t reserve_bytes)
{
    m_text.reserve(reserve_bytes);
}

auto SerializedArrayWriter::append(Value const& element) -> bool
{
    auto const serialized = serialize_response(element);
    if (serialized.error != CanonicalJsonError::none)
    {
        return false;
    }
    m_text.push_back(m_size == 0U ? '[' : ',');
    m_text += serialized.output;
    ++m_size;
    return true;
}

auto SerializedArrayWriter::size() const noexcept -> std::size_t
{
    return m_size;
}

auto SerializedArrayWriter::finish() -> SerializedJson
{
    auto text = std::exchange(m_text, {});
    if (std::exchange(m_size, 0U) == 0U)
    {
        text.push_back('[');
    }
    text.push_back(']');
    return SerializedJson{std::move(text)};
}

} // namespace merovingian::canonicaljson
