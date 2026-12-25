// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/SerializedJson.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/canonicaljson/Value.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <tuple>
#include <utility>
#include <variant>

namespace
{

namespace canonicaljson = merovingian::canonicaljson;

// For every text that serialised JSON accepts (ADR-0909): a response around it is JSON with exactly the members the
// response put there, and the canonical serialisers refuse it.
auto check_splice(std::string const& input) -> void
{
    auto serialized = canonicaljson::SerializedJson::from_text(input);
    if (!serialized.has_value())
    {
        return;
    }
    auto array = canonicaljson::Array{};
    array.push_back(canonicaljson::Value{std::int64_t{1}});
    array.push_back(canonicaljson::Value{*std::move(serialized)});
    array.push_back(canonicaljson::Value{std::int64_t{2}});
    auto const response = canonicaljson::Value{std::move(array)};

    if (canonicaljson::serialize_canonical(response).error == canonicaljson::CanonicalJsonError::none ||
        canonicaljson::serialize_canonical_strict(response).error == canonicaljson::CanonicalJsonError::none)
    {
        std::abort();
    }
    auto const written = canonicaljson::serialize_response(response);
    if (written.error != canonicaljson::CanonicalJsonError::none)
    {
        std::abort();
    }
    auto const reread = canonicaljson::parse_json(written.output);
    if (reread.error == canonicaljson::ParseError::nesting_too_deep)
    {
        // The array around it is one level more than the parser reads.
        return;
    }
    auto const* members = std::get_if<canonicaljson::Array>(&reread.value.storage());
    if (reread.error != canonicaljson::ParseError::none || members == nullptr || members->size() != 3U)
    {
        std::abort();
    }
}

} // namespace

extern "C" auto LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) -> int
{
    auto input = std::string{};
    input.reserve(size);
    for (auto index = std::size_t{0U}; index < size; ++index)
    {
        input.push_back(static_cast<char>(data[index]));
    }

    auto const parsed = merovingian::canonicaljson::parse_lossless(input);
    if (parsed.error == merovingian::canonicaljson::ParseError::none)
    {
        auto const result = merovingian::canonicaljson::serialize_canonical(parsed.value);
        std::ignore = result;
    }
    check_splice(input);
    return 0;
}
