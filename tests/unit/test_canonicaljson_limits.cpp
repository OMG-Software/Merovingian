// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "../support/WithoutAllocationFill.hpp"
#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/ParseResult.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/core/ParseMemoryGate.hpp"
#include "merovingian/core/ParseMemoryPermit.hpp"
#include "merovingian/platform/AllocatorThresholds.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <new>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <variant>

#if defined(__GLIBC__)
#include <malloc.h>
#include <sys/prctl.h>
#endif

// Resident memory says nothing about the allocator under a sanitizer, which keeps freed memory on purpose.
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define MEROVINGIAN_TEST_SANITIZED 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || __has_feature(memory_sanitizer)
#define MEROVINGIAN_TEST_SANITIZED 1
#endif
#endif

// These tests cover the object-member-count DoS fix: an unauthenticated
// caller (e.g. POST /login, /register) could previously submit a body full
// of unique object keys and drive the parser's and serializer's O(n^2)
// duplicate-key scans into billions of string comparisons. Both scans are
// now O(n) via a hash-set membership check, and the parser additionally
// enforces an explicit member-count cap as defense in depth.
namespace
{
[[nodiscard]] auto make_object_with_unique_keys(std::size_t member_count) -> std::string
{
    auto input = std::string{"{"};
    for (auto index = std::size_t{0U}; index < member_count; ++index)
    {
        if (index != 0U)
        {
            input.push_back(',');
        }
        input += "\"k" + std::to_string(index) + "\":0";
    }
    input.push_back('}');
    return input;
}

// An array of `count` groups of nine values in eighteen bytes: the densest shape, one value for two bytes.
[[nodiscard]] auto make_nested_groups(std::size_t count) -> std::string
{
    auto input = std::string{"["};
    input.reserve(count * 18U + 2U);
    for (auto index = std::size_t{0U}; index < count; ++index)
    {
        input += "[[[[[[[[0]]]]]]]],";
    }
    input += "0]";
    return input;
}

// A send_join answer whose state is `count` events of nearly 64 KiB with 32,000 values each, and `filler_bytes` of
// text.
[[nodiscard]] auto make_answer_of_dense_events(std::size_t count, std::size_t filler_bytes) -> std::string
{
    auto zeros = std::string{"0"};
    for (auto index = 1U; index < 32000U; ++index)
    {
        zeros += ",0";
    }
    auto input = std::string{R"({"auth_chain":[],"filler":")"} + std::string(filler_bytes, 'a') + R"(","state":[)";
    for (auto index = std::size_t{0U}; index < count; ++index)
    {
        input += index == 0U ? "" : ",";
        input += R"({"content":{"membership":"join","x":[)" + zeros + R"(]},"depth":)" + std::to_string(index) +
                 R"(,"sender":"@a:b.co","state_key":"@a:b.co","type":"m.room.member"})";
    }
    input += "]}";
    return input;
}

// A signed member event with the shortest names a real room has and no optional member (rooms/v12.md): the fewest
// bytes for its number of values that a room's state is made of.
constexpr auto smallest_member_event = std::string_view{
    R"({"auth_events":["$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","$BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"],)"
    R"("content":{"membership":"join"},"depth":5,"hashes":{"sha256":"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"},)"
    R"("origin_server_ts":1700000000000,"prev_events":["$DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"],)"
    R"("room_id":"!EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE","sender":"@a:b.co","signatures":{"b.co":{"ed25519:1":)"
    R"("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"}},)"
    R"("state_key":"@a:b.co","type":"m.room.member"})"};

#if defined(__GLIBC__) && !defined(MEROVINGIAN_TEST_SANITIZED)
[[nodiscard]] auto resident_bytes() -> std::size_t
{
    auto statm = std::ifstream{"/proc/self/statm"};
    auto total_pages = std::size_t{0U};
    auto resident_pages = std::size_t{0U};
    statm >> total_pages >> resident_pages;
    return resident_pages * 4096U;
}

// To be called by a new thread before it measures. The thread takes over the arena of one that has ended. Whatever is
// free and resident there would hide the growth, and would count as given back afterwards.
auto give_back_free_memory_of_earlier_tests() -> void
{
    std::ignore = malloc_trim(0U);
    // Freeing a block of this size makes the thread's own arena give back its end (ADR-0911).
    ::operator delete(::operator new(std::size_t{96U} * 1024U));
}

// The highest resident memory since the last reset, in bytes.
[[nodiscard]] auto peak_resident_bytes() -> std::size_t
{
    auto status = std::ifstream{"/proc/self/status"};
    auto word = std::string{};
    while (status >> word)
    {
        if (word == "VmHWM:")
        {
            auto kibibytes = std::size_t{0U};
            status >> kibibytes;
            return kibibytes * 1024U;
        }
    }
    return 0U;
}

// False when the kernel does not let this process do it: the peak is then the one of an earlier test.
[[nodiscard]] auto reset_peak_resident_bytes() -> bool
{
    auto clear_refs = std::ofstream{"/proc/self/clear_refs"};
    clear_refs << "5" << std::flush;
    return clear_refs.good();
}

// A test of the runtime hardening makes the whole test process undumpable, and /proc/self/clear_refs then belongs to
// root. Dumpable while this lives.
class DumpableProcess final
{
public:
    DumpableProcess()
        : m_before{::prctl(PR_GET_DUMPABLE, 0, 0, 0, 0)}
    {
        std::ignore = ::prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
    }

    DumpableProcess(DumpableProcess const&) = delete;
    auto operator=(DumpableProcess const&) -> DumpableProcess& = delete;

    ~DumpableProcess() noexcept
    {
        std::ignore = ::prctl(PR_SET_DUMPABLE, m_before, 0, 0, 0);
    }

private:
    int m_before;
};
#endif
} // namespace

SCENARIO("Canonical JSON parser still rejects a duplicate object key after the O(n) rewrite", "[canonicaljson][limits]")
{
    GIVEN("an object with a repeated key")
    {
        auto constexpr input = "{\"a\":1,\"b\":2,\"a\":3}";

        WHEN("it is parsed")
        {
            auto const parsed = merovingian::canonicaljson::parse_lossless(input);

            THEN("duplicate key parsing still fails")
            {
                REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::duplicate_object_key);
            }
        }
    }
}

SCENARIO("Canonical JSON parser accepts a large object below the member cap", "[canonicaljson][limits]")
{
    GIVEN("an object with many unique keys, comfortably under the member cap")
    {
        auto const input = make_object_with_unique_keys(4096U);

        WHEN("it is parsed")
        {
            auto const parsed = merovingian::canonicaljson::parse_lossless(input);

            THEN("the large but legal object still parses")
            {
                REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
                auto const* object = std::get_if<merovingian::canonicaljson::Object>(&parsed.value.storage());
                REQUIRE(object != nullptr);
                REQUIRE(object->size() == 4096U);
            }
        }
    }
}

SCENARIO("Canonical JSON parser rejects an object that exceeds the member cap", "[canonicaljson][limits]")
{
    GIVEN("an object with one more member than the parser's member cap allows")
    {
        auto const input = make_object_with_unique_keys(merovingian::canonicaljson::max_object_members + 1U);

        WHEN("it is parsed")
        {
            auto const parsed = merovingian::canonicaljson::parse_lossless(input);

            THEN("the object is rejected as too_many_object_members")
            {
                REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::too_many_object_members);
            }
        }
    }
}

SCENARIO("Canonical JSON parser accepts an object exactly at the member cap", "[canonicaljson][limits]")
{
    GIVEN("an object with exactly the parser's member cap of unique keys")
    {
        auto const input = make_object_with_unique_keys(merovingian::canonicaljson::max_object_members);

        WHEN("it is parsed")
        {
            auto const parsed = merovingian::canonicaljson::parse_lossless(input);

            THEN("the boundary value is still accepted")
            {
                REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
            }
        }
    }
}

SCENARIO("object_has_duplicate_keys still reports true and false correctly after the O(n) rewrite",
         "[canonicaljson][limits]")
{
    GIVEN("an object with a duplicated key and an object with all-unique keys")
    {
        auto const duplicate_input = std::string{"{\"a\":1,\"b\":2,\"a\":3}"};
        auto const unique_input = make_object_with_unique_keys(2048U);

        // Build the Object trees directly with the general parser bypassed —
        // parse_json/parse_lossless already reject duplicates before
        // serialization would ever see them, so exercise
        // object_has_duplicate_keys against hand-built trees instead.
        auto duplicate_object = merovingian::canonicaljson::Object{};
        duplicate_object.push_back(
            merovingian::canonicaljson::make_member("a", merovingian::canonicaljson::Value{std::int64_t{1}}));
        duplicate_object.push_back(
            merovingian::canonicaljson::make_member("b", merovingian::canonicaljson::Value{std::int64_t{2}}));
        duplicate_object.push_back(
            merovingian::canonicaljson::make_member("a", merovingian::canonicaljson::Value{std::int64_t{3}}));

        auto const parsed_unique = merovingian::canonicaljson::parse_lossless(unique_input);
        REQUIRE(parsed_unique.error == merovingian::canonicaljson::ParseError::none);
        auto const* unique_object = std::get_if<merovingian::canonicaljson::Object>(&parsed_unique.value.storage());
        REQUIRE(unique_object != nullptr);

        WHEN("duplicate detection runs over each tree")
        {
            auto const has_duplicate = merovingian::canonicaljson::object_has_duplicate_keys(duplicate_object);
            auto const has_no_duplicate = merovingian::canonicaljson::object_has_duplicate_keys(*unique_object);

            THEN("the duplicated tree reports true and the all-unique tree reports false")
            {
                REQUIRE(has_duplicate);
                REQUIRE_FALSE(has_no_duplicate);
            }
        }
    }
}

SCENARIO("Permissive JSON parsing refuses integers outside the canonical range without wrapping",
         "[canonicaljson][security][http-7]")
{
    GIVEN("integers above the canonical maximum or below the minimum, including UINT64_MAX")
    {
        auto const input = GENERATE("18446744073709551615", "9007199254740992", "9223372036854775807",
                                    "9223372036854775808", "[18446744073709551615]", "{\"value\":18446744073709551615}",
                                    "-9007199254740992", "-9223372036854775808");
        CAPTURE(input);
        WHEN("the general JSON parser reads the input")
        {
            auto const parsed = merovingian::canonicaljson::parse_json(input);
            THEN("the integer is refused rather than stored as a negative value")
            {
                REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::integer_out_of_range);
                REQUIRE(std::holds_alternative<std::nullptr_t>(parsed.value.storage()));
            }
        }
    }
    GIVEN("the canonical integer boundaries and a floating point value")
    {
        auto const input = GENERATE("9007199254740991", "-9007199254740991", "0", "1.5");
        CAPTURE(input);
        WHEN("the general JSON parser reads the input")
        {
            auto const parsed = merovingian::canonicaljson::parse_json(input);
            THEN("permitted integers and floating point JSON remain supported")
            {
                REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
            }
        }
    }
}

// ADR-0398: X-Matrix authentication rebuilds the signed bytes from the numbers as they were sent.
SCENARIO("Numbers Canonical JSON cannot represent can be kept exactly as they were received",
         "[canonicaljson][raw-numbers]")
{
    GIVEN("a body holding a float, an exponent, an out-of-range integer and a negative zero, keys out of order")
    {
        auto const body = std::string_view{R"({"z":1.50,"y":1E5,"x":9007199254740993,"w":-0,"v":[7,{"b":2,"a":1.0}]})"};

        WHEN("it is parsed keeping those numbers and serialized")
        {
            auto const parsed = merovingian::canonicaljson::parse_preserving_numbers(body);
            REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
            auto const general = merovingian::canonicaljson::serialize_canonical(parsed.value);
            auto const strict = merovingian::canonicaljson::serialize_canonical_strict(parsed.value);

            THEN("each number's bytes survive, the keys are sorted, and the strict path used for hashes refuses it")
            {
                REQUIRE(general.error == merovingian::canonicaljson::CanonicalJsonError::none);
                REQUIRE(general.output == R"({"v":[7,{"a":1.0,"b":2}],"w":-0,"x":9007199254740993,"y":1E5,"z":1.50})");
                REQUIRE(strict.error != merovingian::canonicaljson::CanonicalJsonError::none);
            }
        }

        WHEN("it is parsed by the canonical parser")
        {
            auto const parsed = merovingian::canonicaljson::parse_lossless(body);

            THEN("it is still refused")
            {
                REQUIRE(parsed.error != merovingian::canonicaljson::ParseError::none);
            }
        }
    }

    GIVEN("text that is not JSON, and a bad number form")
    {
        WHEN("it is parsed keeping numbers")
        {
            auto const not_json = merovingian::canonicaljson::parse_preserving_numbers(R"({"a":)");
            auto const leading_zero = merovingian::canonicaljson::parse_preserving_numbers(R"({"a":007})");
            auto const duplicate = merovingian::canonicaljson::parse_preserving_numbers(R"({"a":1.5,"a":2})");

            THEN("every other rule of the parser still holds")
            {
                REQUIRE(not_json.error != merovingian::canonicaljson::ParseError::none);
                REQUIRE(leading_zero.error != merovingian::canonicaljson::ParseError::none);
                REQUIRE(duplicate.error == merovingian::canonicaljson::ParseError::duplicate_object_key);
            }
        }
    }
}

// ADR-0908: the memory of a parse follows the number of values, not the number of bytes.
SCENARIO("A document is refused when it holds more values than its size allows", "[canonicaljson][limits][values]")
{
    GIVEN("an answer of 64 MiB, the largest accepted for a join, made of small nested arrays")
    {
        auto const input = make_nested_groups((std::size_t{64U} * 1024U * 1024U) / 18U - 1U);

        WHEN("it is parsed by each parser")
        {
            auto const lossless = merovingian::canonicaljson::parse_lossless(input);
            auto const json = merovingian::canonicaljson::parse_json(input);
            auto const preserving = merovingian::canonicaljson::parse_preserving_numbers(input);

            THEN("every parser refuses it for its number of values and returns no tree")
            {
                REQUIRE(lossless.error == merovingian::canonicaljson::ParseError::too_many_values);
                REQUIRE(json.error == merovingian::canonicaljson::ParseError::too_many_values);
                REQUIRE(preserving.error == merovingian::canonicaljson::ParseError::too_many_values);
                REQUIRE(std::holds_alternative<std::nullptr_t>(lossless.value.storage()));
                REQUIRE(std::string_view{merovingian::canonicaljson::parse_error_name(lossless.error)} ==
                        "too_many_values");
            }
        }
    }

    GIVEN("a send_join answer of 16 MiB made of the smallest signed member events")
    {
        auto input = std::string{R"({"auth_chain":[],"state":[)"};
        auto events = std::size_t{0U};
        while (input.size() + smallest_member_event.size() + 3U <= std::size_t{16U} * 1024U * 1024U)
        {
            input += events == 0U ? "" : ",";
            input += smallest_member_event;
            ++events;
        }
        input += "]}";

        WHEN("it is parsed")
        {
            auto const parsed = merovingian::canonicaljson::parse_lossless(input);

            THEN("it is accepted with every event")
            {
                REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
                auto const* root = std::get_if<merovingian::canonicaljson::Object>(&parsed.value.storage());
                REQUIRE(root != nullptr);
                auto const* state = std::get_if<merovingian::canonicaljson::Array>(&root->at(1U).value->storage());
                REQUIRE(state != nullptr);
                REQUIRE(state->size() == events);
            }
        }
    }

    // A valid event of 64 KiB can hold about 32,000 values, and any user can send one. A limit that such events reach
    // before they reach the size limits would let one user make a room unjoinable (ADR-0908).
    GIVEN("answers and transactions full of the densest events a room can hold")
    {
        auto const [dense_events, filler_bytes] = GENERATE(table<std::size_t, std::size_t>({
            {5U,   0U                        }, // 300 KiB
            {19U,  0U                        }, // 1.2 MB
            {250U, std::size_t{4000U} * 1000U}, // 20 MB
        }));
        auto const input = make_answer_of_dense_events(dense_events, filler_bytes);
        CAPTURE(dense_events, input.size());

        WHEN("it is parsed by each parser")
        {
            auto const lossless = merovingian::canonicaljson::parse_lossless(input).error;
            auto const json = merovingian::canonicaljson::parse_json(input).error;
            auto const preserving = merovingian::canonicaljson::parse_preserving_numbers(input).error;

            THEN("it is accepted")
            {
                REQUIRE(lossless == merovingian::canonicaljson::ParseError::none);
                REQUIRE(json == merovingian::canonicaljson::ParseError::none);
                REQUIRE(preserving == merovingian::canonicaljson::ParseError::none);
            }
        }
    }

    GIVEN("the densest document of 16 MiB, one value for two bytes")
    {
        auto input = std::string{"[0"};
        input.reserve(std::size_t{16U} * 1024U * 1024U);
        while (input.size() + 3U <= std::size_t{16U} * 1024U * 1024U)
        {
            input += ",0";
        }
        input.push_back(']');

        WHEN("it is parsed")
        {
            auto const error = merovingian::canonicaljson::parse_lossless(input).error;

            THEN("no document up to that size can reach the limit")
            {
                REQUIRE(error == merovingian::canonicaljson::ParseError::none);
            }
        }
    }

    GIVEN("the densest document of 1 MiB, the largest client body")
    {
        auto input = make_nested_groups((std::size_t{1024U} * 1024U) / 18U - 1U);
        input.resize(input.size() - 1U);
        while (input.size() + 3U <= std::size_t{1024U} * 1024U)
        {
            input += ",0";
        }
        input.push_back(']');

        WHEN("it is parsed")
        {
            auto const parsed = merovingian::canonicaljson::parse_json(input);

            THEN("no client body can reach the limit")
            {
                REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
            }
        }
    }
}

SCENARIO("The value limit counts containers and object keys and nothing inside a string",
         "[canonicaljson][limits][values]")
{
    GIVEN("documents and the number of values each holds")
    {
        auto const [input, values] = GENERATE(table<std::string_view, std::size_t>({
            {"0",                                     1U},
            {"[]",                                    1U},
            {"{}",                                    1U},
            {"[ ]",                                   1U},
            {"[0]",                                   2U},
            {"[[],{},[ ],{ }]",                       5U},
            {"[[[[0]]]]",                             5U},
            {"{\"a\":1}",                             3U},
            {" { \"a\" : [ 1 , 2 ] , \"b\" : { } } ", 7U},
            {"[\"[,:{\\\",[[\\\\\",0]",               3U},
            {"{\"a,b\":\"\\\\\",\"c\":[\"]\",\"\"]}", 7U},
        }));
        CAPTURE(input);

        WHEN("each is parsed with a limit of that number, and of one less")
        {
            auto const at_limit = merovingian::canonicaljson::parse_lossless(input, values);
            auto const past_limit = merovingian::canonicaljson::parse_lossless(input, values - 1U);

            THEN("the first is accepted and the second is refused")
            {
                REQUIRE(at_limit.error == merovingian::canonicaljson::ParseError::none);
                REQUIRE(past_limit.error == merovingian::canonicaljson::ParseError::too_many_values);
            }
        }
    }

    GIVEN("a document past the limit of its size")
    {
        auto const input = make_nested_groups(1000000U);

        WHEN("a caller passes a higher limit")
        {
            auto const parsed = merovingian::canonicaljson::parse_lossless(input, input.size());

            THEN("the limit of the parser still holds")
            {
                REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::too_many_values);
            }
        }
    }
}

#if defined(__GLIBC__) && !defined(MEROVINGIAN_TEST_SANITIZED)
SCENARIO("The memory of a large parse goes back to the system when its result is destroyed",
         "[canonicaljson][limits][memory]")
{
    GIVEN("a document of 16 MiB with 3 million values, in a process that has fixed the allocator's thresholds")
    {
        auto input = std::string{R"({"x":)"} + make_nested_groups(340000U) + R"(,"y":")";
        input.append(std::size_t{16U} * 1024U * 1024U - input.size() - 2U, 'a');
        input += "\"}";
        merovingian::platform::fix_allocator_thresholds();
        constexpr auto at_least = std::size_t{100U} * 1024U * 1024U;
        constexpr auto at_most_kept = std::size_t{4U} * 1024U * 1024U;

        WHEN("a thread that lives on parses it and drops the result")
        {
            // A block that is newer than the tree and outlives it keeps the tree's memory in the middle of the arena.
            // Without it the tree is the end of the arena. glibc gives back each of the two in a way of its own.
            auto const keeps_a_newer_block = GENERATE(true, false);
            CAPTURE(keeps_a_newer_block);
            auto error = merovingian::canonicaljson::ParseError::too_many_values;
            auto before = std::size_t{0U};
            auto during = std::size_t{0U};
            auto after = std::size_t{0U};
            // A thread of its own has its own allocator arena, as each request thread does.
            auto worker = std::thread{[&] {
                give_back_free_memory_of_earlier_tests();
                before = resident_bytes();
                auto newer_block = std::string{};
                {
                    auto const parsed = merovingian::canonicaljson::parse_lossless(input);
                    error = parsed.error;
                    during = resident_bytes();
                    if (keeps_a_newer_block)
                    {
                        newer_block.assign(300U, 'k');
                    }
                }
                after = resident_bytes();
            }};
            worker.join();

            THEN("the thread keeps next to nothing of the tree's memory")
            {
                REQUIRE(error == merovingian::canonicaljson::ParseError::none);
                REQUIRE(during > before + at_least);
                REQUIRE(after < before + at_most_kept);
            }
        }

        WHEN("a thread replaces the result by an empty one")
        {
            auto before = std::size_t{0U};
            auto during = std::size_t{0U};
            auto after = std::size_t{0U};
            auto worker = std::thread{[&] {
                give_back_free_memory_of_earlier_tests();
                before = resident_bytes();
                auto parsed = merovingian::canonicaljson::parse_lossless(input);
                during = resident_bytes();
                parsed = merovingian::canonicaljson::ParseResult{};
                after = resident_bytes();
            }};
            worker.join();

            THEN("the old tree was gone before its memory was given back, or it would still be resident")
            {
                REQUIRE(during > before + at_least);
                REQUIRE(after < before + at_most_kept);
            }
        }
    }
}

// ADR-0910: the budget holds only if no document takes more than it is charged.
SCENARIO("No document takes more memory at its peak than it is charged", "[canonicaljson][limits][memory]")
{
    auto const long_key = std::string(22U, 'k');
    auto const [name, levels, members, key, leaf, values_of_leaf] =
        GENERATE_COPY(table<std::string, std::size_t, std::size_t, std::string, std::string, std::size_t>({
            {"nested wide objects, short keys",               30U, 50000U, "",       "0",                            1U},
            {"nested wide objects, keys past the short size", 20U, 50000U, long_key, "0",                            1U},
            {"keys and text past the short size",             16U, 50000U, long_key, "\"" + long_key + "aa\"",       1U},
            {"small objects in wide ones",                    16U, 30000U, long_key, "{\"" + long_key + "aa\":[0]}", 4U},
    }));
    CAPTURE(name);

    GIVEN("a document of many values")
    {
        auto input = std::string{};
        for (auto level = std::size_t{0U}; level < levels; ++level)
        {
            input += '{';
            for (auto member = std::size_t{0U}; member < members; ++member)
            {
                input += '"' + key + std::to_string(member) + "\":" + leaf + ',';
            }
            input += "\"n\":";
        }
        input += "{}" + std::string(levels, '}');
        input.shrink_to_fit();
        auto const values = levels * (members * (1U + values_of_leaf) + 2U) + 1U;

        WHEN("a thread parses it")
        {
            auto error = merovingian::canonicaljson::ParseError::too_many_values;
            auto before = std::size_t{0U};
            auto peak = std::size_t{0U};
            auto reset = false;
            auto const without_fill = merovingian::tests::WithoutAllocationFill{};
            auto const dumpable = DumpableProcess{};
            auto worker = std::thread{[&] {
                give_back_free_memory_of_earlier_tests();
                reset = reset_peak_resident_bytes();
                before = resident_bytes();
                auto const parsed = merovingian::canonicaljson::parse_lossless(input);
                peak = peak_resident_bytes();
                error = parsed.error;
            }};
            worker.join();

            THEN("the peak, the text included, is within the charge")
            {
                REQUIRE(error == merovingian::canonicaljson::ParseError::none);
                REQUIRE(reset);
                REQUIRE(peak > before);
                REQUIRE(peak - before + input.size() <=
                        merovingian::canonicaljson::parse_cost_bytes(input.size(), values));
            }
        }
    }
}
#endif

// ADR-0910: what a parse takes of the process is counted before it takes it.
SCENARIO("A costly document is parsed only while the process has memory for it", "[canonicaljson][limits][memory-gate]")
{
    auto& gate = merovingian::core::ParseMemoryGate::process_wide();
    REQUIRE(gate.held_bytes() == 0U);

    GIVEN("an answer of 1.2 MB with 19 dense events")
    {
        auto const dense = make_answer_of_dense_events(19U, 0U);

        WHEN("its result is moved and then destroyed")
        {
            auto held_by_result = std::uint64_t{0U};
            auto held_after_move = std::uint64_t{0U};
            {
                auto parsed = merovingian::canonicaljson::parse_lossless(dense);
                REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
                held_by_result = gate.held_bytes();
                auto const kept = std::move(parsed);
                held_after_move = gate.held_bytes();
            }

            THEN("its memory is counted for as long as the tree lives")
            {
                // Dense events cost many times their text, so a count of the text alone would fall far short of this.
                REQUIRE(held_by_result > dense.size() * std::uint64_t{20U});
                REQUIRE(held_after_move == held_by_result);
                REQUIRE(gate.held_bytes() == 0U);
            }
        }

        WHEN("its result is replaced by that of a smaller document, and then by an empty one")
        {
            auto parsed = merovingian::canonicaljson::parse_lossless(dense);
            auto const held_by_large = gate.held_bytes();
            parsed = merovingian::canonicaljson::parse_lossless(make_answer_of_dense_events(10U, 0U));
            auto const held_by_smaller = gate.held_bytes();
            auto const smaller_error = parsed.error;
            auto const smaller_has_tree =
                std::holds_alternative<merovingian::canonicaljson::Object>(parsed.value.storage());
            parsed = merovingian::canonicaljson::ParseResult{};

            THEN("only the memory of the tree it has now is counted")
            {
                REQUIRE(smaller_error == merovingian::canonicaljson::ParseError::none);
                REQUIRE(smaller_has_tree);
                REQUIRE(held_by_smaller != 0U);
                REQUIRE(held_by_smaller < held_by_large);
                REQUIRE(gate.held_bytes() == 0U);
                REQUIRE(std::holds_alternative<std::nullptr_t>(parsed.value.storage()));
            }
        }

        WHEN("it turns out not to be JSON")
        {
            auto const parsed = merovingian::canonicaljson::parse_lossless(dense + "x");

            THEN("nothing is held for it")
            {
                REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::trailing_data);
                REQUIRE(gate.held_bytes() == 0U);
            }
        }
    }

    GIVEN("other documents that hold the whole budget")
    {
        auto const others = gate.try_acquire(merovingian::core::parse_memory_budget);
        REQUIRE(others.has_value());

        WHEN("a costly document, ordinary ones and a long text arrive")
        {
            auto const dense = merovingian::canonicaljson::parse_lossless(make_answer_of_dense_events(19U, 0U));
            auto ordinary_transaction = std::string{"["};
            for (auto index = 0U; index < 2000U; ++index)
            {
                ordinary_transaction += smallest_member_event;
                ordinary_transaction += ',';
            }
            ordinary_transaction += "0]";
            auto const ordinary = merovingian::canonicaljson::parse_lossless(ordinary_transaction);
            // Long text takes three times its size and hardly any values.
            // At three times its size, 6 MiB of text needs a permit and 5 MiB stays below the cost that needs none.
            auto const long_text = "\"" + std::string(std::size_t{6U} * 1024U * 1024U, 'a') + "\"";
            auto const lossless_text = merovingian::canonicaljson::parse_lossless(long_text);
            auto const json_text = merovingian::canonicaljson::parse_json(long_text);
            auto const preserving_text = merovingian::canonicaljson::parse_preserving_numbers(long_text);
            auto const short_text =
                merovingian::canonicaljson::parse_json("\"" + std::string(std::size_t{5U} * 1024U * 1024U, 'a') + "\"");

            THEN("only what costs much is refused, with an error that is not about the document")
            {
                REQUIRE(dense.error == merovingian::canonicaljson::ParseError::memory_unavailable);
                REQUIRE(std::holds_alternative<std::nullptr_t>(dense.value.storage()));
                REQUIRE(std::string_view{merovingian::canonicaljson::parse_error_name(dense.error)} ==
                        "memory_unavailable");
                REQUIRE(ordinary.error == merovingian::canonicaljson::ParseError::none);
                REQUIRE(lossless_text.error == merovingian::canonicaljson::ParseError::memory_unavailable);
                REQUIRE(json_text.error == merovingian::canonicaljson::ParseError::memory_unavailable);
                REQUIRE(preserving_text.error == merovingian::canonicaljson::ParseError::memory_unavailable);
                REQUIRE(short_text.error == merovingian::canonicaljson::ParseError::none);
            }
        }
    }

    GIVEN("the largest answer a join accepts, with as many values as the parser accepts")
    {
        auto constexpr bytes = std::size_t{64U} * 1024U * 1024U;

        WHEN("its cost is computed")
        {
            auto const cost =
                merovingian::canonicaljson::parse_cost_bytes(bytes, merovingian::canonicaljson::max_values_for(bytes));

            THEN("the whole budget is just enough for it")
            {
                REQUIRE(cost == merovingian::core::parse_memory_budget);
            }
        }
    }
}
