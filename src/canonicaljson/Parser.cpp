// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/canonicaljson/Parser.hpp"

#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/ParseMemory.hpp"
#include "merovingian/canonicaljson/ParseResult.hpp"
#include "merovingian/core/ParseMemoryGate.hpp"
#include "merovingian/core/ParseMemoryPermit.hpp"
#include "merovingian/core/Utf8.hpp"
#include "yyjson_adapter.h"

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <unordered_set>
#include <utility>

namespace merovingian::canonicaljson
{
namespace
{

    constexpr auto max_depth = std::size_t{64U};
    constexpr auto max_safe_integer = std::int64_t{9007199254740991LL};  // (2^53)-1
    constexpr auto min_safe_integer = std::int64_t{-9007199254740991LL}; // -(2^53)+1

    struct YyjsonDocumentDeleter final
    {
        auto operator()(MerovingianYyjsonDoc* document) const noexcept -> void
        {
            merovingian_yyjson_doc_free(document);
        }
    };

    using YyjsonDocument = std::unique_ptr<MerovingianYyjsonDoc, YyjsonDocumentDeleter>;

    struct ConvertResult final
    {
        Value value{};
        ParseError error{ParseError::none};
    };

    [[nodiscard]] auto map_yyjson_error(MerovingianYyjsonReadCode error) noexcept -> ParseError
    {
        switch (error)
        {
        case MEROVINGIAN_YYJSON_READ_SUCCESS:
            return ParseError::none;
        case MEROVINGIAN_YYJSON_READ_ERROR_EMPTY_CONTENT:
        case MEROVINGIAN_YYJSON_READ_ERROR_UNEXPECTED_END:
        case MEROVINGIAN_YYJSON_READ_ERROR_MORE:
            return ParseError::unexpected_end;
        case MEROVINGIAN_YYJSON_READ_ERROR_UNEXPECTED_CONTENT:
            return ParseError::trailing_data;
        case MEROVINGIAN_YYJSON_READ_ERROR_INVALID_NUMBER:
            return ParseError::invalid_number;
        case MEROVINGIAN_YYJSON_READ_ERROR_INVALID_STRING:
            return ParseError::invalid_string;
        case MEROVINGIAN_YYJSON_READ_ERROR_LITERAL:
            return ParseError::invalid_literal;
        case MEROVINGIAN_YYJSON_READ_ERROR_UNEXPECTED_CHARACTER:
        case MEROVINGIAN_YYJSON_READ_ERROR_JSON_STRUCTURE:
        case MEROVINGIAN_YYJSON_READ_ERROR_INVALID_COMMENT:
        case MEROVINGIAN_YYJSON_READ_ERROR_INVALID_PARAMETER:
        case MEROVINGIAN_YYJSON_READ_ERROR_MEMORY_ALLOCATION:
        case MEROVINGIAN_YYJSON_READ_ERROR_FILE_OPEN:
        case MEROVINGIAN_YYJSON_READ_ERROR_FILE_READ:
        default:
            return ParseError::unexpected_token;
        }
    }

    [[nodiscard]] auto input_is_blank(std::string_view input) noexcept -> bool
    {
        return std::ranges::all_of(input, [](char character) {
            return character == ' ' || character == '\n' || character == '\r' || character == '\t';
        });
    }

    // Canonical-JSON numbers are restricted integer literals per Matrix spec:
    //   "Numbers [...] are represented as base-10 integers".
    // Accept only the shape ^-?(0|[1-9][0-9]*)$. This rejects leading zeros
    // (`01`, `007`), explicit positive signs (`+5`), and any other forms the
    // downstream `std::from_chars` would otherwise happily accept.
    [[nodiscard]] auto is_canonical_int64_token(std::string_view token) noexcept -> bool
    {
        if (token.empty())
        {
            return false;
        }
        auto index = std::size_t{0U};
        auto const has_minus = token[index] == '-';
        if (has_minus)
        {
            if (token.size() == 1U)
            {
                return false;
            }
            ++index;
        }
        if (token[index] == '0')
        {
            // Spec: Matrix v1.19 Appendices § Canonical JSON —
            // "Numbers that are negative zero MUST NOT appear in canonical JSON."
            // "-0" would reach here with has_minus == true; reject it.
            if (has_minus)
            {
                return false;
            }
            return index + 1U == token.size();
        }
        if (token[index] < '1' || token[index] > '9')
        {
            return false;
        }
        ++index;
        while (index < token.size())
        {
            auto const character = token[index];
            if (character < '0' || character > '9')
            {
                return false;
            }
            ++index;
        }
        return true;
    }

    [[nodiscard]] auto raw_number_as_int64(std::string_view token) noexcept -> ConvertResult
    {
        if (token.find_first_of(".eE") != std::string_view::npos)
        {
            return {{}, ParseError::invalid_number};
        }
        if (!is_canonical_int64_token(token))
        {
            return {{}, ParseError::invalid_number};
        }

        auto parsed = std::int64_t{0};
        auto const [ptr, error] = std::from_chars(token.data(), token.data() + token.size(), parsed);
        if (error == std::errc::result_out_of_range)
        {
            return {{}, ParseError::integer_out_of_range};
        }
        if (error != std::errc{} || ptr != token.data() + token.size())
        {
            return {{}, ParseError::invalid_number};
        }
        if (parsed < min_safe_integer || parsed > max_safe_integer)
        {
            return {{}, ParseError::integer_out_of_range};
        }
        return {Value{parsed}, ParseError::none};
    }

    // How many members come before the first one whose key was seen already. A hash set makes the check O(1) for each
    // member: the scan it replaced was O(n^2) in the member count, which an unauthenticated body of 1 MiB of unique
    // keys drove to roughly 1e10 comparisons. The keys are views into the yyjson document.
    [[nodiscard]] auto count_unique_leading_members(MerovingianYyjsonValue* object) -> std::size_t
    {
        auto seen_keys = std::unordered_set<std::string_view>{};
        std::ignore = merovingian_yyjson_object_foreach(
            object,
            [](char const* key_data, std::size_t key_length, MerovingianYyjsonValue*, void* user_data) -> int {
                auto& seen = *static_cast<std::unordered_set<std::string_view>*>(user_data);
                // A key without data is not counted; the conversion reports it.
                return key_data != nullptr && seen.insert(std::string_view{key_data, key_length}).second ? 1 : 0;
            },
            &seen_keys);
        return seen_keys.size();
    }

    // yyjson owns parsed values through the document; conversion copies into
    // Merovingian's canonical JSON tree before the document is released.
    // NOLINTNEXTLINE(misc-no-recursion)
    [[nodiscard]] auto convert_yyjson_value(MerovingianYyjsonValue* value, std::size_t depth,
                                            bool preserve_numbers = false) -> ConvertResult
    {
        if (depth > max_depth)
        {
            return {{}, ParseError::nesting_too_deep};
        }
        if (value == nullptr)
        {
            return {{}, ParseError::unexpected_token};
        }

        switch (merovingian_yyjson_value_type(value))
        {
        case MEROVINGIAN_YYJSON_TYPE_NULL:
            return {Value{nullptr}, ParseError::none};
        case MEROVINGIAN_YYJSON_TYPE_BOOL:
            return {Value{merovingian_yyjson_bool_value(value) != 0}, ParseError::none};
        case MEROVINGIAN_YYJSON_TYPE_RAW: {
            auto length = std::size_t{0U};
            auto const* raw = merovingian_yyjson_raw_data(value, &length);
            if (raw == nullptr)
            {
                return {{}, ParseError::unexpected_token};
            }
            auto converted = raw_number_as_int64({raw, length});
            if (preserve_numbers &&
                (converted.error == ParseError::invalid_number || converted.error == ParseError::integer_out_of_range))
            {
                return {Value{RawNumber{std::string{raw, length}}}, ParseError::none};
            }
            return converted;
        }
        case MEROVINGIAN_YYJSON_TYPE_NUMBER: {
            if (merovingian_yyjson_number_is_integer(value) != 0)
            {
                if (merovingian_yyjson_integer_in_canonical_range(value) == 0)
                {
                    return {{}, ParseError::integer_out_of_range};
                }
                return {Value{static_cast<std::int64_t>(merovingian_yyjson_number_as_int64(value))}, ParseError::none};
            }
            return {Value{merovingian_yyjson_number_as_double(value)}, ParseError::none};
        }
        case MEROVINGIAN_YYJSON_TYPE_STRING: {
            auto length = std::size_t{0U};
            auto const* data = merovingian_yyjson_string_data(value, &length);
            if (data == nullptr)
            {
                return {{}, ParseError::invalid_string};
            }
            return {Value{std::string{data, length}}, ParseError::none};
        }
        case MEROVINGIAN_YYJSON_TYPE_ARRAY: {
            auto array = Array{};
            array.reserve(merovingian_yyjson_array_size(value));

            struct ArrayContext final
            {
                Array* array;
                std::size_t depth;
                bool preserve_numbers;
                ParseError error{ParseError::none};
            };

            auto context = ArrayContext{&array, depth, preserve_numbers};
            auto const completed = merovingian_yyjson_array_foreach(
                value,
                [](MerovingianYyjsonValue* item, void* user_data) -> int {
                    auto& callback_context = *static_cast<ArrayContext*>(user_data);
                    auto converted =
                        convert_yyjson_value(item, callback_context.depth + 1U, callback_context.preserve_numbers);
                    if (converted.error != ParseError::none)
                    {
                        callback_context.error = converted.error;
                        return 0;
                    }
                    callback_context.array->push_back(std::move(converted.value));
                    return 1;
                },
                &context);
            if (completed == 0)
            {
                return {{}, context.error};
            }
            return {Value{std::move(array)}, ParseError::none};
        }
        case MEROVINGIAN_YYJSON_TYPE_OBJECT: {
            // Defense-in-depth cap: reject pathologically wide objects before
            // doing any conversion work at all. See Parser.hpp for the
            // max_object_members size rationale. yyjson_obj_size (wrapped by
            // merovingian_yyjson_object_size) reports the raw syntactic
            // member count, independent of the duplicate-key check below.
            if (merovingian_yyjson_object_size(value) > max_object_members)
            {
                return {{}, ParseError::too_many_object_members};
            }

            auto object = Object{};
            object.reserve(merovingian_yyjson_object_size(value));

            // The members up to the first repeated key, or all of them. The set of keys is gone before any member is
            // converted: kept for that long, one would be alive for each level of nesting, and nested wide objects
            // would take a quarter more memory (ADR-0910).
            auto const unique_members = count_unique_leading_members(value);

            struct ObjectContext final
            {
                Object* object;
                std::size_t depth;
                bool preserve_numbers;
                std::size_t unique_members;
                ParseError error{ParseError::none};
            };

            auto context = ObjectContext{&object, depth, preserve_numbers, unique_members};
            auto const completed = merovingian_yyjson_object_foreach(
                value,
                [](char const* key_data, std::size_t key_length, MerovingianYyjsonValue* member_value,
                   void* user_data) -> int {
                    auto& callback_context = *static_cast<ObjectContext*>(user_data);
                    if (key_data == nullptr)
                    {
                        callback_context.error = ParseError::invalid_string;
                        return 0;
                    }
                    if (callback_context.object->size() == callback_context.unique_members)
                    {
                        callback_context.error = ParseError::duplicate_object_key;
                        return 0;
                    }

                    auto converted = convert_yyjson_value(member_value, callback_context.depth + 1U,
                                                          callback_context.preserve_numbers);
                    if (converted.error != ParseError::none)
                    {
                        callback_context.error = converted.error;
                        return 0;
                    }
                    callback_context.object->push_back(
                        make_member(std::string{key_data, key_length}, std::move(converted.value)));
                    return 1;
                },
                &context);
            if (completed == 0)
            {
                return {{}, context.error};
            }
            return {Value{std::move(object)}, ParseError::none};
        }
        case MEROVINGIAN_YYJSON_TYPE_UNKNOWN:
        default:
            break;
        }

        return {{}, ParseError::unexpected_token};
    }

} // namespace

auto parse_error_name(ParseError error) noexcept -> char const*
{
    switch (error)
    {
    case ParseError::none:
        return "none";
    case ParseError::trailing_data:
        return "trailing_data";
    case ParseError::unexpected_end:
        return "unexpected_end";
    case ParseError::unexpected_token:
        return "unexpected_token";
    case ParseError::invalid_literal:
        return "invalid_literal";
    case ParseError::invalid_string:
        return "invalid_string";
    case ParseError::invalid_escape:
        return "invalid_escape";
    case ParseError::invalid_unicode_escape:
        return "invalid_unicode_escape";
    case ParseError::invalid_number:
        return "invalid_number";
    case ParseError::integer_out_of_range:
        return "integer_out_of_range";
    case ParseError::duplicate_object_key:
        return "duplicate_object_key";
    case ParseError::nesting_too_deep:
        return "nesting_too_deep";
    case ParseError::too_many_object_members:
        return "too_many_object_members";
    case ParseError::too_many_values:
        return "too_many_values";
    case ParseError::memory_unavailable:
        return "memory_unavailable";
    }

    return "unexpected_token";
}

auto utf8_is_valid(std::string_view value) noexcept -> bool
{
    return core::utf8_is_valid(value);
}

namespace
{

    using YyjsonReader = MerovingianYyjsonDoc* (*)(char const*, std::size_t, MerovingianYyjsonReadCode*);

    // The number of values `input` holds if it is JSON, counted as yyjson counts them; counting stops once it is past
    // `enough`. It only reads the text, so a document is judged before yyjson takes 16 bytes for each of its values.
    // Every value but the first follows a comma, a colon, or the bracket of a container that is not empty.
    [[nodiscard]] auto count_values(std::string_view input, std::size_t enough) noexcept -> std::size_t
    {
        auto count = std::size_t{1U};
        auto in_string = false;
        auto after_open_bracket = false;
        for (auto index = std::size_t{0U}; index < input.size(); ++index)
        {
            auto const character = input[index];
            if (in_string)
            {
                if (character == '\\')
                {
                    ++index;
                }
                in_string = character != '"';
                continue;
            }
            if (character == ' ' || character == '\n' || character == '\r' || character == '\t')
            {
                continue;
            }
            auto const first_in_container = after_open_bracket && character != ']' && character != '}';
            if (first_in_container || character == ',' || character == ':')
            {
                ++count;
            }
            if (count > enough)
            {
                return count;
            }
            after_open_bracket = character == '[' || character == '{';
            in_string = character == '"';
        }
        return count;
    }

    [[nodiscard]] auto parse_admitted_document(std::string_view input, std::size_t value_limit,
                                               std::optional<core::ParseMemoryPermit> permit, YyjsonReader read,
                                               bool preserve_numbers) -> ParseResult
    {
        auto result = ParseResult{
            ParseMemory{input.size(), std::move(permit)},
            {},
            ParseError::none
        };
        auto error = MEROVINGIAN_YYJSON_READ_SUCCESS;
        auto const document = YyjsonDocument{read(input.data(), input.size(), &error)};
        if (document == nullptr)
        {
            result.error = map_yyjson_error(error);
            return result;
        }

        // C5: reject trailing-garbage payloads. yyjson stops after one value by
        // default when no flag is set, but it does not surface the bytes-read
        // count as an error code; we have to compare document->dat_read against
        // the input length ourselves. A successful read that did not consume
        // every byte is treated as trailing_data, per canonical JSON.
        if (merovingian_yyjson_doc_bytes_read(document.get()) != input.size())
        {
            result.error = ParseError::trailing_data;
            return result;
        }

        // yyjson's own count decides; the count of the text above only spares its allocations.
        if (merovingian_yyjson_doc_value_count(document.get()) > value_limit)
        {
            result.error = ParseError::too_many_values;
            return result;
        }

        auto converted = convert_yyjson_value(merovingian_yyjson_doc_root(document.get()), 0U, preserve_numbers);
        result.value = std::move(converted.value);
        result.error = converted.error;
        return result;
    }

    [[nodiscard]] auto parse_document(std::string_view input, std::size_t max_values, YyjsonReader read,
                                      bool preserve_numbers) -> ParseResult
    {
        if (input_is_blank(input))
        {
            return {{}, {}, ParseError::unexpected_end};
        }

        if (!utf8_is_valid(input))
        {
            return {{}, {}, ParseError::invalid_string};
        }

        auto const value_limit = std::min(max_values, max_values_for(input.size()));
        // A value takes at least two bytes and the first one may take one, so most input is judged by its size alone.
        auto values = input.size() / 2U + 1U;
        if (values > value_limit || parse_cost_bytes(input.size(), values) > core::unmetered_parse_cost)
        {
            values = count_values(input, value_limit);
        }
        if (values > value_limit)
        {
            return {{}, {}, ParseError::too_many_values};
        }
        // Leave to take the memory this document needs; none while others hold too much.
        auto permit = core::ParseMemoryGate::process_wide().try_acquire(parse_cost_bytes(input.size(), values));
        if (!permit.has_value())
        {
            return {{}, {}, ParseError::memory_unavailable};
        }

        auto result = parse_admitted_document(input, value_limit, std::move(permit), read, preserve_numbers);
        if (result.error != ParseError::none)
        {
            // There is no tree, so nothing is held for it while the caller answers.
            return {{}, {}, result.error};
        }
        return result;
    }

} // namespace

auto parse_lossless(std::string_view input, std::size_t max_values) -> ParseResult
{
    return parse_document(input, max_values, merovingian_yyjson_read_raw_numbers, false);
}

auto parse_preserving_numbers(std::string_view input, std::size_t max_values) -> ParseResult
{
    return parse_document(input, max_values, merovingian_yyjson_read_raw_numbers, true);
}

auto parse_json(std::string_view input, std::size_t max_values) -> ParseResult
{
    return parse_document(input, max_values, merovingian_yyjson_read_numbers, false);
}

} // namespace merovingian::canonicaljson
