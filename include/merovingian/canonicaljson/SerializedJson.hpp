// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace merovingian::canonicaljson
{

class Value;

// One JSON value as text, for a response that carries it on unread: the text costs its own size, where the tree it
// stands for costs 23 to 64 times as much (ADR-0909). serialize_response writes the text out byte for byte, and every
// other serialiser refuses it, so it can never reach a hash or a signature. To a reader of Value::storage() it is none
// of the JSON types.
//
// Splicing text into JSON is safe only if the text is one whole JSON value in valid UTF-8. So there is no way to make
// one from text on trust: the two factories below and SerializedArrayWriter are the only ones, and each proves it.
class SerializedJson final
{
public:
    // The output of serialize_response for `value`, or nothing if it refuses the value. The tree is no longer needed.
    [[nodiscard]] static auto from_value(Value const& value) -> std::optional<SerializedJson>;

    // `text` itself, if parse_json accepts it, or nothing. The tree of that parse is freed before this returns. Text
    // read from the store takes this way too: a check here costs less than what trusting a damaged row would. Text of
    // more than 200,000 values can also give nothing because the memory for the check is taken now (ADR-0910); no event
    // can hold as many.
    [[nodiscard]] static auto from_text(std::string text) -> std::optional<SerializedJson>;

    // Never empty, except in an object that was moved from, which the serialisers refuse.
    [[nodiscard]] auto text() const noexcept -> std::string_view;

private:
    friend class SerializedArrayWriter;

    explicit SerializedJson(std::string text) noexcept;

    std::string m_text;
};

} // namespace merovingian::canonicaljson
