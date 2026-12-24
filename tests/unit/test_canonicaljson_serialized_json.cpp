// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// ADR-0909: a response may carry JSON text that is already serialised. These tests hold the two rules that make it
// safe: only text proved to be one JSON value is spliced, and nothing that is hashed or signed accepts it.

#include "../support/RequireValue.hpp"
#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/RawNumber.hpp"
#include "merovingian/canonicaljson/SerializedArrayWriter.hpp"
#include "merovingian/canonicaljson/SerializedJson.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/canonicaljson/Signable.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/events/EventHashResult.hpp"
#include "merovingian/events/EventId.hpp"
#include "merovingian/events/EventSigner.hpp"
#include "merovingian/events/Redaction.hpp"
#include "merovingian/rooms/RoomVersionPolicy.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace
{
namespace canonicaljson = merovingian::canonicaljson;

[[nodiscard]] auto spliced(std::string text) -> canonicaljson::Value
{
    return canonicaljson::Value{
        merovingian::tests::require_value(canonicaljson::SerializedJson::from_text(std::move(text)))};
}

[[nodiscard]] auto event_with(std::string key, canonicaljson::Value value) -> canonicaljson::Value
{
    auto object = canonicaljson::Object{};
    object.push_back(canonicaljson::make_member("type", canonicaljson::Value{std::string{"m.room.message"}}));
    object.push_back(canonicaljson::make_member(std::move(key), std::move(value)));
    return canonicaljson::Value{std::move(object)};
}

// The factories are the only way in: neither a string nor nothing makes one.
static_assert(!std::is_default_constructible_v<canonicaljson::SerializedJson>);
static_assert(!std::is_constructible_v<canonicaljson::SerializedJson, std::string>);
static_assert(!std::is_constructible_v<canonicaljson::SerializedJson, canonicaljson::SerializedArrayWriter&>);
static_assert(std::is_nothrow_move_constructible_v<canonicaljson::Value>);
} // namespace

SCENARIO("A response writes serialised JSON out byte for byte", "[canonicaljson][serialized-json]")
{
    GIVEN("text with unsorted keys, spaces, escapes, a float and non-ASCII characters, nested in objects and arrays")
    {
        auto const text = std::string{"{ \"z\": 1.50, \"a\":\"\\u0041\\\"\\n\xC3\xA9\" }"};
        auto inner = canonicaljson::Object{};
        inner.push_back(canonicaljson::make_member("quote\"key", spliced(text)));
        auto array = canonicaljson::Array{};
        array.push_back(spliced("null"));
        array.push_back(canonicaljson::Value{std::move(inner)});
        array.push_back(spliced("[]"));
        auto root = canonicaljson::Object{};
        root.push_back(canonicaljson::make_member("b", canonicaljson::Value{std::move(array)}));
        root.push_back(canonicaljson::make_member("a", spliced("\"x\"")));
        auto const value = canonicaljson::Value{std::move(root)};

        WHEN("the response is serialised, and a copy of it")
        {
            auto const result = canonicaljson::serialize_response(value);
            auto const copy = value;
            auto const copied = canonicaljson::serialize_response(copy);

            THEN("the text is there unchanged, the keys around it are escaped and sorted, and the whole is JSON")
            {
                REQUIRE(result.error == canonicaljson::CanonicalJsonError::none);
                REQUIRE(result.output == R"({"a":"x","b":[null,{"quote\"key":)" + text + "},[]]}");
                REQUIRE(copied.output == result.output);
                REQUIRE(canonicaljson::parse_json(result.output).error == canonicaljson::ParseError::none);
            }
        }
    }

    GIVEN("a tree without serialised JSON")
    {
        auto const parsed = canonicaljson::parse_json(R"({"b":[1,2.5,null,true],"a":{"d":"\u0001","c":{}}})");
        REQUIRE(parsed.error == canonicaljson::ParseError::none);

        WHEN("it is serialised for a response and canonically, and made into serialised JSON")
        {
            auto const response = canonicaljson::serialize_response(parsed.value);
            auto const canonical = canonicaljson::serialize_canonical(parsed.value);
            auto const from_value = canonicaljson::SerializedJson::from_value(parsed.value);

            THEN("all three texts are the same")
            {
                REQUIRE(response.output == R"({"a":{"c":{},"d":"\u0001"},"b":[1,2.5,null,true]})");
                REQUIRE(canonical.output == response.output);
                REQUIRE(merovingian::tests::require_value(from_value).text() == response.output);
            }
        }
    }
}

SCENARIO("Text that is not one valid JSON value cannot be made into serialised JSON",
         "[canonicaljson][serialized-json][security]")
{
    GIVEN("text that would break or change the JSON around it")
    {
        auto const text = GENERATE(as<std::string>{}, "", "   ", "{", "1,2", "1}", "{\"a\":1},\"admin\":true", "\"open",
                                   "\"\xFF\"", "\"\xED\xA0\x80\"", "\"line\nbreak\"", "{\"a\":1,\"a\":2}", "nan", "01",
                                   "// c\n1", "9007199254740993");
        CAPTURE(text);

        WHEN("it is offered")
        {
            auto const serialized = canonicaljson::SerializedJson::from_text(text);

            THEN("it is refused")
            {
                REQUIRE(!serialized.has_value());
            }
        }
    }

    GIVEN("values the serialiser has no JSON for")
    {
        auto duplicate = canonicaljson::Object{};
        duplicate.push_back(canonicaljson::make_member("a", canonicaljson::Value{}));
        duplicate.push_back(canonicaljson::make_member("a", canonicaljson::Value{}));

        WHEN("each is offered")
        {
            auto const from_duplicate =
                canonicaljson::SerializedJson::from_value(canonicaljson::Value{std::move(duplicate)});
            auto const from_bad_text =
                canonicaljson::SerializedJson::from_value(canonicaljson::Value{std::string{"\xFF"}});
            auto const from_infinity = canonicaljson::SerializedJson::from_value(
                canonicaljson::Value{std::numeric_limits<double>::infinity()});
            auto const from_nan = canonicaljson::SerializedJson::from_value(
                canonicaljson::Value{std::numeric_limits<double>::quiet_NaN()});

            THEN("each is refused")
            {
                REQUIRE(!from_duplicate.has_value());
                REQUIRE(!from_bad_text.has_value());
                REQUIRE(!from_infinity.has_value());
                REQUIRE(!from_nan.has_value());
            }
        }
    }

    GIVEN("raw numbers whose token is not one JSON number")
    {
        auto moved =
            std::vector<canonicaljson::RawNumber>{canonicaljson::RawNumber{"1234567890123456789012345678901234567890"}};
        // The number is longer than the small string buffer, so the move takes its storage and leaves an empty token.
        auto const kept = std::move(moved.front());
        // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): the emptied token is what is tested.
        auto tokens = std::vector<std::string>{moved.front().token};
        for (auto const* token : {"1,\"admin\":true", "-", "01", "1.", ".5", "1e", "1e+", "+1", "0x1", "1 ", " 1",
                                  "NaN", "Infinity", "\"1\"", "1}", "--1", "1.5.5", "1e5.0"})
        {
            tokens.emplace_back(token);
        }

        WHEN("each is offered, and serialised by the serialisers that take raw numbers")
        {
            auto accepted = std::vector<std::string>{};
            for (auto const& token : tokens)
            {
                auto const event = event_with("a", canonicaljson::Value{canonicaljson::RawNumber{token}});
                if (canonicaljson::SerializedJson::from_value(event).has_value() ||
                    canonicaljson::serialize_response(event).error !=
                        canonicaljson::CanonicalJsonError::invalid_number ||
                    canonicaljson::serialize_canonical(event).error !=
                        canonicaljson::CanonicalJsonError::invalid_number)
                {
                    accepted.push_back(token);
                }
            }

            THEN("each is refused")
            {
                REQUIRE(!kept.token.empty());
                REQUIRE(accepted.empty());
            }
        }
    }

    GIVEN("raw numbers as a parse gives them")
    {
        auto const token =
            GENERATE(as<std::string>{}, "0", "-0", "1.50", "1E5", "-12.5e-07", "9007199254740993", "1e+9");
        CAPTURE(token);

        WHEN("each is offered")
        {
            auto const made =
                canonicaljson::SerializedJson::from_value(canonicaljson::Value{canonicaljson::RawNumber{token}});

            THEN("it is taken byte for byte")
            {
                REQUIRE(merovingian::tests::require_value(made).text() == token);
            }
        }
    }

    GIVEN("serialised JSON whose text was moved away")
    {
        auto source = canonicaljson::SerializedJson::from_text("\"a text longer than the small string buffer\"");
        auto const target = merovingian::tests::require_value(std::move(source));
        // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): the emptied object is what is tested.
        auto const emptied = canonicaljson::Value{merovingian::tests::require_value(source)};

        WHEN("the emptied one is serialised")
        {
            auto const result = canonicaljson::serialize_response(event_with("content", emptied));

            THEN("the response is refused rather than sent with a hole in it")
            {
                REQUIRE(!target.text().empty());
                REQUIRE(result.error == canonicaljson::CanonicalJsonError::invalid_string);
                REQUIRE(result.output.empty());
            }
        }
    }
}

SCENARIO("Serialised JSON never reaches bytes that are hashed, signed or stored as canonical",
         "[canonicaljson][serialized-json][security]")
{
    GIVEN("an event whose content is serialised JSON, even though its text is already canonical")
    {
        auto const event = event_with("content", spliced(R"({"body":"x"})"));

        WHEN("each function that makes such bytes is given it")
        {
            auto const canonical = canonicaljson::serialize_canonical(event);
            auto const strict = canonicaljson::serialize_canonical_strict(event);
            auto const signable = canonicaljson::make_signable_object_view(event);
            auto const signing_payload = merovingian::events::make_event_signing_payload(event);
            auto const content_hash = merovingian::events::make_content_hash(event);

            THEN("each refuses with an error and gives no bytes")
            {
                auto constexpr refused = canonicaljson::CanonicalJsonError::serialized_json_not_allowed;
                REQUIRE(canonical.error == refused);
                REQUIRE(canonical.output.empty());
                REQUIRE(strict.error == refused);
                REQUIRE(strict.output.empty());
                REQUIRE(signable.error == refused);
                REQUIRE(signable.output.empty());
                REQUIRE(signing_payload.error == refused);
                REQUIRE(signing_payload.output.empty());
                REQUIRE(content_hash.sha256.empty());
                REQUIRE(content_hash.error == "serialized_json_not_allowed");
            }
        }
    }

    GIVEN("serialised JSON only in the members that signing leaves out")
    {
        auto const event = event_with("unsigned", spliced(R"({"age":1})"));

        WHEN("the signed form is made")
        {
            auto const signable = canonicaljson::make_signable_object_view(event);

            THEN("it is made without that text")
            {
                REQUIRE(signable.error == canonicaljson::CanonicalJsonError::none);
                REQUIRE(signable.output == R"({"type":"m.room.message"})");
            }
        }
    }
}

// Redaction keeps no member of a content that is not an object. Without a refusal the hash and the signature would be
// made over an empty content, with no error, and differ from those of the event itself.
SCENARIO("An event whose redacted form would lose serialised JSON gets no reference hash and no signature",
         "[canonicaljson][serialized-json][redaction][security]")
{
    auto const version = GENERATE(as<std::string>{}, "6", "10", "11", "12");
    CAPTURE(version);
    auto const* policy = merovingian::rooms::find_room_version_policy(version);
    REQUIRE(policy != nullptr);

    GIVEN("a member event whose content, or the third-party invite in it, is serialised JSON")
    {
        auto const whole_content = GENERATE(true, false);
        CAPTURE(whole_content);
        auto const invite = std::string{R"({"signed":{"mxid":"@a:b","token":"t"}})"};
        auto content = canonicaljson::Object{};
        content.push_back(canonicaljson::make_member("membership", canonicaljson::Value{std::string{"invite"}}));
        content.push_back(canonicaljson::make_member("third_party_invite", spliced(invite)));
        auto event = canonicaljson::Object{};
        event.push_back(canonicaljson::make_member("type", canonicaljson::Value{std::string{"m.room.member"}}));
        event.push_back(canonicaljson::make_member(
            "content", whole_content ? spliced(R"({"membership":"invite","third_party_invite":)" + invite + "}")
                                     : canonicaljson::Value{std::move(content)}));
        auto const value = canonicaljson::Value{std::move(event)};

        WHEN("it is redacted, hashed and signed")
        {
            auto const redacted = merovingian::events::redact_event(value, *policy);
            auto const hash = merovingian::events::make_reference_hash(value, *policy);
            auto const event_id = merovingian::events::make_reference_hash_event_id(value, *policy);
            auto const payload = merovingian::events::make_event_signing_payload(value, *policy);

            THEN("each refuses with an error and gives no bytes")
            {
                CHECK(!redacted.error.empty());
                CHECK(std::get_if<canonicaljson::Object>(&redacted.event.storage()) == nullptr);
                CHECK(!hash.error.empty());
                CHECK(hash.sha256.empty());
                CHECK(!event_id.error.empty());
                CHECK(event_id.event_id.empty());
                CHECK(payload.error != canonicaljson::CanonicalJsonError::none);
                CHECK(payload.output.empty());
            }
        }
    }

    GIVEN("a message event whose serialised JSON is only in members that redaction removes")
    {
        auto content = canonicaljson::Object{};
        content.push_back(canonicaljson::make_member("body", spliced("\"x\"")));
        auto const value = event_with("content", canonicaljson::Value{std::move(content)});
        auto const plain = event_with("content", canonicaljson::Value{canonicaljson::Object{}});

        WHEN("its signing payload is made")
        {
            auto const payload = merovingian::events::make_event_signing_payload(value, *policy);

            THEN("it is that of the redacted event, as for any other value there")
            {
                REQUIRE(payload.error == canonicaljson::CanonicalJsonError::none);
                REQUIRE(payload.output == merovingian::events::make_event_signing_payload(plain, *policy).output);
            }
        }
    }
}

SCENARIO("A reader of the tree sees serialised JSON as none of the JSON types", "[canonicaljson][serialized-json]")
{
    GIVEN("serialised JSON of an object")
    {
        auto const value = spliced(R"({"a":1})");

        WHEN("its storage is read as each type")
        {
            auto const& storage = value.storage();

            THEN("no type matches")
            {
                REQUIRE(std::get_if<std::nullptr_t>(&storage) == nullptr);
                REQUIRE(std::get_if<bool>(&storage) == nullptr);
                REQUIRE(std::get_if<std::int64_t>(&storage) == nullptr);
                REQUIRE(std::get_if<double>(&storage) == nullptr);
                REQUIRE(std::get_if<std::string>(&storage) == nullptr);
                REQUIRE(std::get_if<canonicaljson::Array>(&storage) == nullptr);
                REQUIRE(std::get_if<canonicaljson::Object>(&storage) == nullptr);
                REQUIRE(std::get_if<canonicaljson::RawNumber>(&storage) == nullptr);
            }
        }
    }
}

SCENARIO("An array written element by element is the text of the same array", "[canonicaljson][serialized-json]")
{
    GIVEN("elements of each kind, one of them serialised JSON")
    {
        auto elements = canonicaljson::Array{};
        elements.push_back(canonicaljson::Value{std::string{"a \"quoted\" \xC3\xA9\n"}});
        elements.push_back(event_with("content", spliced(R"({"z":1, "a":[]})")));
        elements.push_back(canonicaljson::Value{});
        elements.push_back(canonicaljson::Value{canonicaljson::Array{}});

        WHEN("they are written with no size to reserve, too small a one and a large one")
        {
            auto const reserve = GENERATE(std::size_t{0U}, std::size_t{3U}, std::size_t{4096U});
            CAPTURE(reserve);
            auto writer = canonicaljson::SerializedArrayWriter{reserve};
            for (auto const& element : elements)
            {
                REQUIRE(writer.append(element));
            }
            auto const written = writer.size();
            auto const array = writer.finish();
            auto const expected = canonicaljson::serialize_response(canonicaljson::Value{elements}, reserve);

            THEN("the text is what serialize_response makes of the array, and the writer starts again empty")
            {
                REQUIRE(written == elements.size());
                REQUIRE(array.text() == expected.output);
                REQUIRE(expected.output == canonicaljson::serialize_response(canonicaljson::Value{elements}).output);
                REQUIRE(writer.size() == 0U);
                REQUIRE(writer.finish().text() == "[]");
            }
        }
    }

    GIVEN("a writer that is given nothing")
    {
        auto writer = canonicaljson::SerializedArrayWriter{};

        WHEN("it is finished")
        {
            auto const array = writer.finish();

            THEN("the array is empty, and valid")
            {
                REQUIRE(array.text() == "[]");
            }
        }
    }
}

SCENARIO("An element the serialiser refuses leaves no trace in the array", "[canonicaljson][serialized-json][security]")
{
    GIVEN("elements with no JSON text, before, between and after good ones")
    {
        auto duplicate = canonicaljson::Object{};
        duplicate.push_back(canonicaljson::make_member("a", canonicaljson::Value{}));
        duplicate.push_back(canonicaljson::make_member("a", canonicaljson::Value{}));
        auto writer = canonicaljson::SerializedArrayWriter{};

        WHEN("all are offered")
        {
            auto const bad_first = writer.append(canonicaljson::Value{std::string{"\xFF"}});
            auto const good_first = writer.append(canonicaljson::Value{std::int64_t{1}});
            // Refused late: the serialiser has written a part of this one when it meets the bad member.
            auto const bad_middle = writer.append(event_with("z", canonicaljson::Value{std::string{"\xFF"}}));
            auto const bad_duplicate = writer.append(canonicaljson::Value{std::move(duplicate)});
            auto const good_last = writer.append(canonicaljson::Value{true});
            auto const bad_last = writer.append(canonicaljson::Value{std::numeric_limits<double>::quiet_NaN()});
            auto const written = writer.size();
            auto const array = writer.finish();

            THEN("each is reported, and the array holds the good ones only")
            {
                REQUIRE(!bad_first);
                REQUIRE(!bad_middle);
                REQUIRE(!bad_duplicate);
                REQUIRE(!bad_last);
                REQUIRE(good_first);
                REQUIRE(good_last);
                REQUIRE(written == 2U);
                REQUIRE(array.text() == "[1,true]");
            }
        }
    }

    GIVEN("a written array as the content of an event")
    {
        auto writer = canonicaljson::SerializedArrayWriter{};
        REQUIRE(writer.append(canonicaljson::Value{std::int64_t{1}}));
        auto const event = event_with("content", canonicaljson::Value{writer.finish()});

        WHEN("the serialisers whose output is stored, hashed or signed are given it")
        {
            auto const canonical = canonicaljson::serialize_canonical(event);
            auto const strict = canonicaljson::serialize_canonical_strict(event);

            THEN("each refuses it, as any other serialised JSON")
            {
                REQUIRE(canonical.error == canonicaljson::CanonicalJsonError::serialized_json_not_allowed);
                REQUIRE(strict.error == canonicaljson::CanonicalJsonError::serialized_json_not_allowed);
            }
        }
    }
}
