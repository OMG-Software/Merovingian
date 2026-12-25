// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/canonicaljson/SerializedJson.hpp"

#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/canonicaljson/Value.hpp"

#include <utility>

namespace merovingian::canonicaljson
{

SerializedJson::SerializedJson(std::string text) noexcept
    : m_text{std::move(text)}
{
}

auto SerializedJson::from_value(Value const& value) -> std::optional<SerializedJson>
{
    auto result = serialize_response(value);
    if (result.error != CanonicalJsonError::none)
    {
        return std::nullopt;
    }
    // The serialiser grows its output by doubling. Responses hold many of these for long, so give the rest back.
    result.output.shrink_to_fit();
    return SerializedJson{std::move(result.output)};
}

auto SerializedJson::from_text(std::string text) -> std::optional<SerializedJson>
{
    if (parse_json(text).error != ParseError::none)
    {
        return std::nullopt;
    }
    return SerializedJson{std::move(text)};
}

auto SerializedJson::text() const noexcept -> std::string_view
{
    return m_text;
}

} // namespace merovingian::canonicaljson
