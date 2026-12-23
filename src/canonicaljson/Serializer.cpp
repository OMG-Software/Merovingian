// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/canonicaljson/Serializer.hpp"

#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/SerializeResult.hpp"
#include "merovingian/canonicaljson/SerializedJson.hpp"

#include <algorithm>
#include <array>
#include <clocale>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace merovingian::canonicaljson
{
namespace
{

    // What the output is for, which decides the values it may hold.
    enum class Purpose : unsigned char
    {
        signed_data,
        general,
        response,
    };

    [[nodiscard]] auto hex_digit(unsigned char value) noexcept -> char
    {
        constexpr auto digits =
            std::array<char, 16U>{'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};
        return digits[value & 0x0FU];
    }

    // Removes the leading digits of `text`; false when there are none.
    [[nodiscard]] auto skip_digits(std::string_view& text) noexcept -> bool
    {
        auto const digits = std::min(text.find_first_not_of("0123456789"), text.size());
        text.remove_prefix(digits);
        return digits != 0U;
    }

    // RFC 8259, section 6: [ minus ] int [ frac ] [ exp ], and nothing after it. A token is written out as it is, so
    // anything else could end the number and add JSON of its own.
    [[nodiscard]] auto is_json_number(std::string_view text) noexcept -> bool
    {
        if (text.starts_with('-'))
        {
            text.remove_prefix(1U);
        }
        if (text.starts_with('0'))
        {
            text.remove_prefix(1U);
        }
        else if (!skip_digits(text))
        {
            return false;
        }
        if (text.starts_with('.'))
        {
            text.remove_prefix(1U);
            if (!skip_digits(text))
            {
                return false;
            }
        }
        if (text.starts_with('e') || text.starts_with('E'))
        {
            text.remove_prefix(1U);
            if (text.starts_with('+') || text.starts_with('-'))
            {
                text.remove_prefix(1U);
            }
            if (!skip_digits(text))
            {
                return false;
            }
        }
        return text.empty();
    }

    auto append_control_escape(std::string& output, unsigned char value) -> void
    {
        output += "\\u00";
        output.push_back(hex_digit(static_cast<unsigned char>(value >> 4U)));
        output.push_back(hex_digit(value));
    }

    auto append_escaped_string(std::string& output, std::string_view value) -> void
    {
        output.push_back('"');
        for (auto const character : value)
        {
            auto const byte = static_cast<unsigned char>(character);
            switch (character)
            {
            case '"':
                output += "\\\"";
                break;
            case '\\':
                output += "\\\\";
                break;
            case '\b':
                output += "\\b";
                break;
            case '\f':
                output += "\\f";
                break;
            case '\n':
                output += "\\n";
                break;
            case '\r':
                output += "\\r";
                break;
            case '\t':
                output += "\\t";
                break;
            default:
                if (byte < 0x20U)
                {
                    append_control_escape(output, byte);
                }
                else
                {
                    output.push_back(character);
                }
                break;
            }
        }
        output.push_back('"');
    }

    [[nodiscard]] auto append_value(std::string& output, Value const& value, Purpose purpose) -> CanonicalJsonError;

    // Shortest decimal representation that round-trips exactly. Escalates
    // %g precision with snprintf/strtod until the formatted text parses back
    // to the exact same bit pattern, rather than relying on std::to_chars'
    // floating-point overload — that overload is part of C++17 but several
    // supported toolchains (e.g. NetBSD's libstdc++ build) only implement
    // to_chars for integers, making a floating-point call ambiguous at
    // compile time. Unlike std::to_string (fixed 6 fractional digits), this
    // cannot silently collapse a small magnitude value like 1e-7 to "0.0" —
    // a real bug in the previous implementation. Only used by the non-strict
    // (general JSON response) serialization path; see
    // serialize_canonical_strict for the signing/hashing path, which rejects
    // floats outright instead.
    // snprintf/strtod both consult LC_NUMERIC (#435): under a non-C numeric
    // locale %g emits e.g. "1,5", and the strtod round-trip check succeeds in
    // the same locale — producing output that is invalid JSON for every
    // conforming parser. Replace the active locale's decimal separator with
    // '.' so the serialized text is locale-independent. (std::to_chars for
    // doubles would avoid this entirely but is unavailable on several
    // supported toolchains, e.g. NetBSD's libstdc++ build.)
    [[nodiscard]] auto normalize_decimal_point(std::string text) -> std::string
    {
        auto const* locale_info = std::localeconv();
        if (locale_info == nullptr || locale_info->decimal_point == nullptr)
        {
            return text;
        }
        auto const decimal_point = std::string_view{locale_info->decimal_point};
        if (decimal_point.empty() || decimal_point == ".")
        {
            return text;
        }
        auto const position = text.find(decimal_point);
        if (position != std::string::npos)
        {
            text.replace(position, decimal_point.size(), ".");
        }
        return text;
    }

    [[nodiscard]] auto format_double(double value) -> std::string
    {
        auto buffer = std::array<char, 32U>{};
        for (auto precision = 1; precision <= 17; ++precision)
        {
            auto const written = std::snprintf(buffer.data(), buffer.size(), "%.*g", precision, value);
            if (written <= 0 || static_cast<std::size_t>(written) >= buffer.size())
            {
                continue;
            }
            char* end = nullptr;
            auto const round_tripped = std::strtod(buffer.data(), &end);
            if (end == buffer.data() + written && round_tripped == value)
            {
                return normalize_decimal_point(std::string{buffer.data(), static_cast<std::size_t>(written)});
            }
        }
        // 17 significant decimal digits always round-trips an IEEE-754 double;
        // this is an unreachable fallback if the loop above ever fails to find
        // a round-tripping precision by 17.
        auto const written = std::snprintf(buffer.data(), buffer.size(), "%.17g", value);
        return normalize_decimal_point(std::string{buffer.data(), static_cast<std::size_t>(written > 0 ? written : 0)});
    }

    // The functions below append to one buffer, so a deep value is not copied again at each level above it.

    // JSON arrays recurse through nested values; value tree depth is parser-bounded.
    // NOLINTNEXTLINE(misc-no-recursion)
    [[nodiscard]] auto append_array(std::string& output, Array const& array, Purpose purpose) -> CanonicalJsonError
    {
        output.push_back('[');
        auto first = true;
        for (auto const& item : array)
        {
            if (!first)
            {
                output.push_back(',');
            }
            first = false;
            if (auto const error = append_value(output, item, purpose); error != CanonicalJsonError::none)
            {
                return error;
            }
        }
        output.push_back(']');
        return CanonicalJsonError::none;
    }

    // JSON objects recurse through nested values; value tree depth is parser-bounded.
    // NOLINTNEXTLINE(misc-no-recursion)
    [[nodiscard]] auto append_object(std::string& output, Object const& object, Purpose purpose) -> CanonicalJsonError
    {
        if (object_has_duplicate_keys(object))
        {
            return CanonicalJsonError::duplicate_object_key;
        }

        auto members = std::vector<ObjectMember const*>{};
        members.reserve(object.size());
        for (auto const& member : object)
        {
            if (member.value == nullptr || !string_is_valid_for_json(member.key))
            {
                return CanonicalJsonError::invalid_string;
            }
            members.push_back(&member);
        }

        std::sort(members.begin(), members.end(), [](ObjectMember const* lhs, ObjectMember const* rhs) noexcept {
            return lhs->key < rhs->key;
        });

        output.push_back('{');
        auto first = true;
        for (auto const* member : members)
        {
            if (!first)
            {
                output.push_back(',');
            }
            first = false;
            append_escaped_string(output, member->key);
            output.push_back(':');
            if (auto const error = append_value(output, *member->value, purpose); error != CanonicalJsonError::none)
            {
                return error;
            }
        }
        output.push_back('}');
        return CanonicalJsonError::none;
    }

    // Canonical JSON values can be trees; recursion is bounded for parsed inputs.
    // NOLINTNEXTLINE(misc-no-recursion)
    [[nodiscard]] auto append_value(std::string& output, Value const& value, Purpose purpose) -> CanonicalJsonError
    {
        auto const& storage = value.storage();
        if (std::holds_alternative<std::nullptr_t>(storage))
        {
            output += "null";
            return CanonicalJsonError::none;
        }
        if (auto const* boolean = std::get_if<bool>(&storage); boolean != nullptr)
        {
            output += *boolean ? "true" : "false";
            return CanonicalJsonError::none;
        }
        if (auto const* integer = std::get_if<std::int64_t>(&storage); integer != nullptr)
        {
            output += std::to_string(*integer);
            return CanonicalJsonError::none;
        }
        if (auto const* number = std::get_if<double>(&storage); number != nullptr)
        {
            // Canonical JSON MUST NOT contain floats in signed/hashed data
            // (docs/matrix-v1.19-spec/appendices.md#canonical-json). The
            // strict signing/hashing path (serialize_canonical_strict, used by
            // EventSigner.cpp and EventId.cpp) fails closed here instead of
            // producing a plausible-looking bad hash. The general-purpose path
            // (serialize_canonical) is also used for ordinary, never-signed
            // JSON responses that legitimately contain floats — e.g. the
            // m.tag `order` field — so it still serializes them, now with a
            // correct shortest-round-tripping representation rather than the
            // previous std::to_string-based one, which silently corrupted
            // small magnitudes (e.g. 1e-7) to "0.0".
            // JSON has no text for an infinity or a NaN, so no path writes one.
            if (purpose == Purpose::signed_data || !std::isfinite(*number))
            {
                return CanonicalJsonError::float_not_allowed;
            }
            output += format_double(*number);
            return CanonicalJsonError::none;
        }
        if (auto const* raw = std::get_if<RawNumber>(&storage); raw != nullptr)
        {
            if (purpose == Purpose::signed_data)
            {
                return CanonicalJsonError::float_not_allowed;
            }
            if (!is_json_number(raw->token))
            {
                return CanonicalJsonError::invalid_number;
            }
            output += raw->token;
            return CanonicalJsonError::none;
        }
        if (auto const* serialized = std::get_if<SerializedJson>(&storage); serialized != nullptr)
        {
            if (purpose != Purpose::response)
            {
                return CanonicalJsonError::serialized_json_not_allowed;
            }
            // Only an object that was moved from is empty. No text here would break the JSON around it.
            if (serialized->text().empty())
            {
                return CanonicalJsonError::invalid_string;
            }
            output += serialized->text();
            return CanonicalJsonError::none;
        }
        if (auto const* string = std::get_if<std::string>(&storage); string != nullptr)
        {
            if (!string_is_valid_for_json(*string))
            {
                return CanonicalJsonError::invalid_string;
            }
            append_escaped_string(output, *string);
            return CanonicalJsonError::none;
        }
        if (auto const* array = std::get_if<Array>(&storage); array != nullptr)
        {
            return append_array(output, *array, purpose);
        }
        if (auto const* object = std::get_if<Object>(&storage); object != nullptr)
        {
            return append_object(output, *object, purpose);
        }

        return CanonicalJsonError::invalid_string;
    }

    [[nodiscard]] auto serialize_for(Value const& value, Purpose purpose, std::size_t reserve_bytes = 0U)
        -> SerializeResult
    {
        auto output = std::string{};
        output.reserve(reserve_bytes);
        if (auto const error = append_value(output, value, purpose); error != CanonicalJsonError::none)
        {
            return {{}, error};
        }
        return {std::move(output), CanonicalJsonError::none};
    }

} // namespace

auto canonical_json_error_name(CanonicalJsonError error) noexcept -> char const*
{
    switch (error)
    {
    case CanonicalJsonError::none:
        return "none";
    case CanonicalJsonError::duplicate_object_key:
        return "duplicate_object_key";
    case CanonicalJsonError::invalid_string:
        return "invalid_string";
    case CanonicalJsonError::float_not_allowed:
        return "float_not_allowed";
    case CanonicalJsonError::invalid_number:
        return "invalid_number";
    case CanonicalJsonError::serialized_json_not_allowed:
        return "serialized_json_not_allowed";
    }

    return "invalid_string";
}

auto string_is_valid_for_json(std::string_view value) noexcept -> bool
{
    return utf8_is_valid(value);
}

auto object_has_duplicate_keys(Object const& object) -> bool
{
    // Previously an O(n^2) nested begin/end scan, called at the top of
    // serialize_object on every serialize_canonical / serialize_canonical_strict
    // — an unauthenticated CPU-exhaustion DoS on a wide enough object (see
    // Parser.cpp's matching duplicate-key rewrite for the full analysis).
    // `object` outlives this function call and is never mutated here, so
    // string_view keys aliasing its members are safe for the loop's duration.
    auto seen_keys = std::unordered_set<std::string_view>{};
    seen_keys.reserve(object.size());
    for (auto const& member : object)
    {
        if (!seen_keys.insert(member.key).second)
        {
            return true;
        }
    }

    return false;
}

auto serialize_canonical(Value const& value) -> SerializeResult
{
    return serialize_for(value, Purpose::general);
}

auto serialize_canonical_strict(Value const& value) -> SerializeResult
{
    return serialize_for(value, Purpose::signed_data);
}

auto serialize_response(Value const& value, std::size_t reserve_bytes) -> SerializeResult
{
    return serialize_for(value, Purpose::response, reserve_bytes);
}

auto json_string_bytes(std::string_view text) noexcept -> std::uint64_t
{
    auto bytes = std::uint64_t{0U};
    for (auto const character : text)
    {
        // As append_escaped_string; the five control characters with a short form are counted as the others.
        bytes += static_cast<unsigned char>(character) < 0x20U ? 6U : (character == '"' || character == '\\' ? 2U : 1U);
    }
    return bytes;
}

} // namespace merovingian::canonicaljson
