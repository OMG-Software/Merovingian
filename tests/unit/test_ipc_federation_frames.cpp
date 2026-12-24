// SPDX-License-Identifier: GPL-3.0-or-later

#include "../support/FreeParseMemory.hpp"
#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/core/ParseMemoryPermit.hpp"
#include "merovingian/ipc/IpcChannel.hpp"
#include "merovingian/ipc/FederationIpcFrames.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <limits>
#include <optional>
#include <string>

namespace
{

using merovingian::homeserver::LocalHttpRequest;
using merovingian::homeserver::LocalHttpResponse;
using merovingian::http::OutboundError;
using merovingian::http::OutboundHeader;
using merovingian::http::OutboundRequest;
using merovingian::http::OutboundResult;
using merovingian::ipc::deserialize_fed_response;
using merovingian::ipc::deserialize_outbound_http_request;
using merovingian::ipc::deserialize_outbound_http_response;
using merovingian::ipc::frame_bytes_for_response_cap;
using merovingian::ipc::frame_bytes_for_transport_caps;
using merovingian::ipc::ipc_json_get_str;
using merovingian::ipc::ipc_json_get_u64;
using merovingian::ipc::ipc_json_str;
using merovingian::ipc::kIpcMaxFrameBytes;
using merovingian::ipc::read_worker_request;
using merovingian::ipc::serialize_fed_request;
using merovingian::ipc::serialize_fed_response;
using merovingian::ipc::serialize_outbound_http_request;
using merovingian::ipc::serialize_outbound_http_response;
using merovingian::ipc::serialize_room_sync_notification;
using merovingian::ipc::serialize_room_sync_result;

} // namespace

SCENARIO("IPC frame sizing covers request string escaping as well as response base64", "[ipc][limits]")
{
    GIVEN("a small join response cap and the configured federation request budgets")
    {
        constexpr auto mib = std::uint64_t{1024U * 1024U};
        constexpr auto transaction_bytes = std::uint64_t{20U} * mib;
        constexpr auto header_bytes = std::uint64_t{32768U};
        constexpr auto start_line_bytes = std::uint64_t{8192U};

        WHEN("the shared transport frame cap is resolved")
        {
            auto const frame_bytes =
                frame_bytes_for_transport_caps(1U * mib, transaction_bytes, 1U * mib, header_bytes, start_line_bytes);

            THEN("the request expansion budget governs even though the join response cap is low")
            {
                REQUIRE(frame_bytes > frame_bytes_for_response_cap(1U * mib));
                REQUIRE(frame_bytes >= 6U * (transaction_bytes + header_bytes + start_line_bytes) + 2U * mib);
            }
        }
    }
}

SCENARIO("IPC frame sizing saturates rather than wrapping for invalidly large inputs", "[ipc][limits]")
{
    GIVEN("transport limits at the uint64 boundary")
    {
        WHEN("the frame cap is computed")
        {
            constexpr auto max_u64 = std::numeric_limits<std::uint64_t>::max();
            auto const frame_bytes = frame_bytes_for_transport_caps(max_u64, max_u64, max_u64, max_u64, max_u64);

            THEN("the result leaves room for the authenticated-encryption tag in the uint32 wire length")
            {
                REQUIRE(frame_bytes == std::numeric_limits<std::uint32_t>::max() - 17U);
            }
        }
    }
}

SCENARIO("IPC JSON escaping preserves common special characters", "[ipc][federation][json]")
{
    GIVEN("a string containing JSON metacharacters")
    {
        auto const raw = std::string{"line1\nline2\tquote\"backslash\\"};

        WHEN("it is escaped for an IPC frame")
        {
            auto const escaped = ipc_json_str(raw);

            THEN("control characters become escape sequences and quotes/backslashes are escaped")
            {
                REQUIRE(escaped.find("\\n") != std::string::npos);
                REQUIRE(escaped.find("\\t") != std::string::npos);
                REQUIRE(escaped.find("\\\"") != std::string::npos);
                REQUIRE(escaped.find("\\\\") != std::string::npos);
            }
        }
    }
}

SCENARIO("IPC JSON string extraction round-trips simple escaped values", "[ipc][federation][json]")
{
    GIVEN("a JSON object with an escaped string value")
    {
        auto const json = std::string{R"({"room_id":"!room:example.com","type":"m.room.message"})"};

        WHEN("the room_id value is extracted")
        {
            THEN("the original unescaped string is returned")
            {
                REQUIRE(ipc_json_get_str(json, "room_id") == "!room:example.com");
            }
        }

        WHEN("a missing key is requested")
        {
            THEN("an empty string is returned")
            {
                REQUIRE(ipc_json_get_str(json, "missing").empty());
            }
        }
    }
}

SCENARIO("fed_request frame round-trips a LocalHttpRequest", "[ipc][federation][frame]")
{
    GIVEN("a typical inbound federation request")
    {
        auto original = LocalHttpRequest{};
        original.method = "PUT";
        original.target = "/_matrix/federation/v1/send/txn-1";
        original.body = R"({"origin":"remote.example","pdus":[]})";
        original.remote_addr = "203.0.113.1";

        WHEN("it is serialized and deserialized")
        {
            auto const serialized = serialize_fed_request(original);
            auto const roundtripped = read_worker_request(serialized).fed_request;

            THEN("method, target, body and remote address are preserved")
            {
                REQUIRE(roundtripped.method == original.method);
                REQUIRE(roundtripped.target == original.target);
                REQUIRE(roundtripped.body == original.body);
                REQUIRE(roundtripped.remote_addr == original.remote_addr);
            }
        }
    }
}

SCENARIO("fed_request frame escapes body content that contains JSON delimiters", "[ipc][federation][frame]")
{
    GIVEN("a federation request whose body contains quotes and backslashes")
    {
        auto original = LocalHttpRequest{};
        original.method = "PUT";
        original.target = "/_matrix/federation/v1/invite/!room:example.com/$ev";
        original.body = std::string{R"({"key":"value\"with\"quotes"})"};
        original.remote_addr = "203.0.113.1";

        WHEN("it is serialized and deserialized")
        {
            auto const roundtripped = read_worker_request(serialize_fed_request(original)).fed_request;

            THEN("the body is identical to the original")
            {
                REQUIRE(roundtripped.body == original.body);
            }
        }
    }
}

SCENARIO("fed_request body containing a headers-shaped substring is not misparsed",
         "[ipc][federation][frame][security]")
{
    // Regression for issue #320: the previous hand-rolled substring scanner
    // searched for `"headers":[` anywhere in the frame, so a body string value
    // that itself contained that text was misparsed as the real headers array
    // (and escaped quotes inside it terminated values early). The frame is now
    // parsed as a DOM, so a value shaped like structure is just a string.
    GIVEN("a request whose body embeds a headers-shaped substring with escapes")
    {
        auto original = LocalHttpRequest{};
        original.method = "PUT";
        original.target = "/_matrix/federation/v1/send/txn-2";
        original.remote_addr = "203.0.113.7";
        original.headers.push_back({"Content-Type", "application/json"});
        // The body carries a literal `"headers":[...]` fragment and an escaped
        // quote — exactly the text that fooled the old scanner.
        original.body = R"(payload "headers":[{"n":"x","v":"a\"b"}] end)";

        WHEN("it is serialized and deserialized")
        {
            auto const roundtripped = read_worker_request(serialize_fed_request(original)).fed_request;

            THEN("the body is preserved verbatim and only the real header survives")
            {
                REQUIRE(roundtripped.body == original.body);
                REQUIRE(roundtripped.headers.size() == 1U);
                REQUIRE(roundtripped.headers[0].name == "Content-Type");
                REQUIRE(roundtripped.headers[0].value == "application/json");
            }
        }
    }
}

SCENARIO("fed_request frame strips credential headers but preserves other headers",
         "[ipc][federation][frame][security]")
{
    // #323: credential headers (Authorization, X-Matrix) must never cross the
    // IPC boundary, even when a caller populated them. The worker receives
    // only the verified peer identity, not the raw peer credential.
    GIVEN("a federation request whose headers include a raw Authorization value")
    {
        auto original = LocalHttpRequest{};
        original.method = "GET";
        original.target = "/_matrix/federation/v1/state/!room:example.com";
        original.headers.push_back({"Authorization", "X-Matrix origin=...,destination=...,key=...,sig=..."});
        original.headers.push_back({"X-Matrix", "origin=...,sig=..."});
        original.headers.push_back({"Content-Type", "application/json"});

        WHEN("it is serialized and deserialized for IPC")
        {
            auto const roundtripped = read_worker_request(serialize_fed_request(original)).fed_request;

            THEN("the credential headers are dropped and only the safe header survives")
            {
                REQUIRE(roundtripped.headers.size() == 1U);
                REQUIRE(roundtripped.headers[0].name == "Content-Type");
                REQUIRE(roundtripped.headers[0].value == "application/json");
            }
        }
    }
}

SCENARIO("fed_response frame round-trips a LocalHttpResponse", "[ipc][federation][frame]")
{
    GIVEN("a typical federation response")
    {
        auto original = LocalHttpResponse{};
        original.status = 200U;
        original.body = R"({"origin":"local.example","pdus":[]})";
        original.headers.push_back({"Content-Type", "application/json"});

        WHEN("it is serialized and deserialized")
        {
            auto const roundtripped = deserialize_fed_response(serialize_fed_response(original));

            THEN("status, body and headers are preserved")
            {
                REQUIRE(roundtripped.status == original.status);
                REQUIRE(roundtripped.body == original.body);
                REQUIRE(roundtripped.headers.size() == 1U);
                REQUIRE(roundtripped.headers[0].first == "Content-Type");
                REQUIRE(roundtripped.headers[0].second == "application/json");
            }
        }
    }
}

SCENARIO("fed_response frame handles non-200 statuses and special body characters", "[ipc][federation][frame]")
{
    GIVEN("a 404 response whose body contains JSON special characters")
    {
        auto original = LocalHttpResponse{};
        original.status = 404U;
        original.body = std::string{R"({"errcode":"M_NOT_FOUND","error":"can't \"find\" it"})"};
        original.headers.push_back({"Server", "merovingian"});

        WHEN("it is serialized and deserialized")
        {
            auto const roundtripped = deserialize_fed_response(serialize_fed_response(original));

            THEN("status, body and headers are preserved exactly")
            {
                REQUIRE(roundtripped.status == 404U);
                REQUIRE(roundtripped.body == original.body);
                REQUIRE(roundtripped.headers[0].first == "Server");
                REQUIRE(roundtripped.headers[0].second == "merovingian");
            }
        }
    }
}

SCENARIO("fed_response frame carries a large body containing NUL bytes without busting the IPC frame cap",
         "[ipc][federation][frame][regression]")
{
    // Regression for issue #342: fed_response previously embedded the body via
    // raw JSON-string escaping, which turns each control byte (e.g. NUL) into
    // a 6-byte "\u00XX" escape. A response body at
    // OutboundRequest::max_response_body_bytes (16 MiB by default) filled
    // with control bytes could balloon to ~6x its raw size, busting the IPC
    // frame cap and getting silently dropped. The body is now base64-encoded
    // before framing, a fixed 4/3 expansion regardless of content.
    GIVEN("a response body at the default max_response_body_bytes size, filled with NUL bytes")
    {
        auto const max_body = OutboundRequest{}.max_response_body_bytes;
        auto original = LocalHttpResponse{};
        original.status = 200U;
        original.body = std::string(max_body, '\0');

        WHEN("it is serialized for IPC")
        {
            auto const serialized = serialize_fed_response(original);

            THEN("the serialized frame body stays within the IPC frame cap")
            {
                REQUIRE(serialized.size() <= kIpcMaxFrameBytes);
            }

            AND_THEN("the body round-trips byte-for-byte, including every NUL byte")
            {
                auto const roundtripped = deserialize_fed_response(serialized);
                REQUIRE(roundtripped.status == 200U);
                REQUIRE(roundtripped.body == original.body);
                REQUIRE(roundtripped.body.size() == max_body);
            }
        }
    }
}

SCENARIO("IPC JSON string extraction handles every escape sequence", "[ipc][federation][json]")
{
    GIVEN("a JSON object containing escaped control characters")
    {
        auto const json = std::string{R"({"value":"bell\bform\fnewline\nreturn\rtab\tquote\"slash\\"})"};

        WHEN("the value is extracted")
        {
            THEN("every escape is decoded back to the original byte")
            {
                auto const expected = std::string{"bell\bform\fnewline\nreturn\rtab\tquote\"slash\\"};
                REQUIRE(ipc_json_get_str(json, "value") == expected);
            }
        }

        AND_WHEN("a key is missing")
        {
            THEN("an empty string is returned")
            {
                REQUIRE(ipc_json_get_str(json, "missing").empty());
            }
        }
    }
}

SCENARIO("IPC JSON escaping covers control characters", "[ipc][federation][json]")
{
    GIVEN("a string containing a null byte and common escapes")
    {
        auto raw = std::string{"newline\nreturn\rtab\t"};
        raw += '\0';
        raw += "end";

        WHEN("it is escaped for an IPC frame")
        {
            auto const escaped = ipc_json_str(raw);

            THEN("control characters are represented as JSON unicode escapes")
            {
                REQUIRE(escaped.find("\\n") != std::string::npos);
                REQUIRE(escaped.find("\\r") != std::string::npos);
                REQUIRE(escaped.find("\\t") != std::string::npos);
                REQUIRE(escaped.find("\\u0000") != std::string::npos);
            }
        }
    }
}

SCENARIO("fed_response frame defaults invalid or missing status to 500", "[ipc][federation][frame]")
{
    // The "body" field is base64 (see base64_encode_body/base64_decode_body
    // in FederationIpcFrames.cpp), so hand-crafted frames below carry the
    // base64 form of the intended body: "{}" -> "e30=", "error" -> "ZXJyb3I=",
    // "teapot" -> "dGVhcG90".
    GIVEN("a response JSON with status 0")
    {
        auto const json = R"({"type":"fed_response","status":0,"body":"e30="})";

        WHEN("it is deserialized")
        {
            auto const response = deserialize_fed_response(json);

            THEN("the status is normalized to 500")
            {
                REQUIRE(response.status == 500U);
                REQUIRE(response.body == "{}");
            }
        }
    }

    GIVEN("a response JSON with a status above the HTTP range")
    {
        auto const json = R"({"type":"fed_response","status":1234,"body":"ZXJyb3I="})";

        WHEN("it is deserialized")
        {
            auto const response = deserialize_fed_response(json);

            THEN("the status is normalized to 500")
            {
                REQUIRE(response.status == 500U);
                REQUIRE(response.body == "error");
            }
        }
    }

    GIVEN("a response JSON with whitespace after the status key")
    {
        auto const json = R"({"type":"fed_response","status": 418,"body":"dGVhcG90"})";

        WHEN("it is deserialized")
        {
            auto const response = deserialize_fed_response(json);

            THEN("the whitespace is tolerated and the status is preserved")
            {
                REQUIRE(response.status == 418U);
                REQUIRE(response.body == "teapot");
            }
        }
    }
}

SCENARIO("fed_request frame carries the verified identity, not the raw access_token",
         "[ipc][federation][frame][security]")
{
    // #323: the main process verifies the X-Matrix signature and forwards only
    // the verified peer identity over the authenticated IPC channel. The raw
    // peer Authorization header (access_token) must not appear in the frame, so
    // a compromised worker cannot harvest the peer's reusable origin/key/sig.
    GIVEN("an inbound federation request with a verified peer identity")
    {
        auto original = LocalHttpRequest{};
        original.method = "PUT";
        original.target = "/_matrix/federation/v1/send/txn123";
        original.remote_addr = "203.0.113.5";
        // access_token holds the raw peer credential; main must clear it before
        // serialization so it never crosses IPC.
        original.access_token = "X-Matrix origin=\"remote.example\",destination=\"local.example\","
                                "key=\"ed25519:abc\",sig=\"base64sighere\"";
        original.body = R"({"pdus":[]})";
        original.sig_verified = true;
        original.verified_origin = "remote.example";
        original.verified_key_id = "ed25519:abc";

        WHEN("the request is serialized and deserialized for IPC")
        {
            auto const serialized = serialize_fed_request(original);
            auto const roundtripped = read_worker_request(serialized).fed_request;

            THEN("the verified identity is preserved and the raw credential is absent")
            {
                REQUIRE(roundtripped.sig_verified);
                REQUIRE(roundtripped.verified_origin == "remote.example");
                REQUIRE(roundtripped.verified_key_id == "ed25519:abc");
                // No access_token field is emitted or read back.
                REQUIRE(roundtripped.access_token.empty());
            }

            THEN("no access_token field appears in the serialized frame")
            {
                REQUIRE(serialized.find("access_token") == std::string::npos);
                REQUIRE(serialized.find("sig=\"base64sighere\"") == std::string::npos);
            }

            THEN("all other fields are also preserved")
            {
                REQUIRE(roundtripped.method == original.method);
                REQUIRE(roundtripped.target == original.target);
                REQUIRE(roundtripped.remote_addr == original.remote_addr);
                REQUIRE(roundtripped.body == original.body);
            }
        }
    }

    GIVEN("an inbound federation request with no verified identity")
    {
        auto original = LocalHttpRequest{};
        original.method = "GET";
        original.target = "/_matrix/federation/v1/key/server";
        original.remote_addr = "203.0.113.5";

        WHEN("it is serialized and deserialized for IPC")
        {
            auto const roundtripped = read_worker_request(serialize_fed_request(original)).fed_request;

            THEN("sig_verified is false and the verified identity fields are empty")
            {
                REQUIRE_FALSE(roundtripped.sig_verified);
                REQUIRE(roundtripped.verified_origin.empty());
                REQUIRE(roundtripped.verified_key_id.empty());
                REQUIRE(roundtripped.access_token.empty());
            }
        }
    }
}

SCENARIO("fed_request frame tolerates empty bodies and skipped headers", "[ipc][federation][frame]")
{
    GIVEN("a request with an empty body and no headers")
    {
        auto original = LocalHttpRequest{};
        original.method = "GET";
        original.target = "/_matrix/federation/v1/key/server";
        original.remote_addr = "203.0.113.1";

        WHEN("it is serialized and deserialized")
        {
            auto const roundtripped = read_worker_request(serialize_fed_request(original)).fed_request;

            THEN("method, target and remote address are preserved and the body is empty")
            {
                REQUIRE(roundtripped.method == original.method);
                REQUIRE(roundtripped.target == original.target);
                REQUIRE(roundtripped.remote_addr == original.remote_addr);
                REQUIRE(roundtripped.body.empty());
                REQUIRE(roundtripped.headers.empty());
            }
        }
    }

    GIVEN("a request whose headers include an empty name")
    {
        auto original = LocalHttpRequest{};
        original.method = "GET";
        original.target = "/_matrix/federation/v1/query/profile";
        original.headers.push_back({"", "ignored"});
        original.headers.push_back({"X-Valid", "kept"});

        WHEN("it is serialized and deserialized")
        {
            auto const roundtripped = read_worker_request(serialize_fed_request(original)).fed_request;

            THEN("the empty-name header is dropped and the valid header is kept")
            {
                REQUIRE(roundtripped.headers.size() == 1U);
                REQUIRE(roundtripped.headers[0].name == "X-Valid");
                REQUIRE(roundtripped.headers[0].value == "kept");
            }
        }
    }
}

// --- outbound_http_request frames ------------------------------------------------

SCENARIO("outbound_http_request round-trips a minimal GET request", "[ipc][federation][outbound]")
{
    GIVEN("a minimal GET request with a single pinned address and default timeouts")
    {
        auto original = OutboundRequest{};
        original.method = "GET";
        original.url = "https://matrix.example.com:8448/_matrix/federation/v1/query/profile"
                       "?user_id=%40alice%3Aexample.com";
        original.pinned_addresses.push_back("198.51.100.1:8448");

        WHEN("it is serialized and deserialized over IPC")
        {
            auto const rt = deserialize_outbound_http_request(serialize_outbound_http_request(original));

            THEN("method, URL and pinned address are preserved")
            {
                REQUIRE(rt.method == original.method);
                REQUIRE(rt.url == original.url);
                REQUIRE(rt.pinned_addresses.size() == 1U);
                REQUIRE(rt.pinned_addresses[0] == "198.51.100.1:8448");
                REQUIRE(rt.body.empty());
                REQUIRE(rt.headers.empty());
            }

            THEN("default timeout values survive the round-trip")
            {
                REQUIRE(rt.connect_timeout_seconds == 10U);
                REQUIRE(rt.total_timeout_seconds == 60U);
            }
        }
    }
}

SCENARIO("outbound_http_request round-trips a POST request with a JSON body", "[ipc][federation][outbound]")
{
    GIVEN("a POST send_join request carrying a signed event body")
    {
        auto original = OutboundRequest{};
        original.method = "POST";
        original.url = "https://remote.example:8448/_matrix/federation/v1/send_join/!room:remote.example/$ev";
        original.headers.push_back({"Content-Type", "application/json"});
        original.headers.push_back({"Authorization", "X-Matrix origin=\"local.example\",destination=\"remote.example\","
                                                     "key=\"ed25519:K001\",sig=\"base64sighere==\""});
        original.body =
            R"({"type":"m.room.member","state_key":"@alice:local.example","content":{"membership":"join"}})";
        original.pinned_addresses.push_back("203.0.113.10:8448");

        WHEN("it is serialized and deserialized over IPC")
        {
            auto const rt = deserialize_outbound_http_request(serialize_outbound_http_request(original));

            THEN("method, URL, body, and all headers are preserved")
            {
                REQUIRE(rt.method == "POST");
                REQUIRE(rt.url == original.url);
                REQUIRE(rt.body == original.body);
                REQUIRE(rt.headers.size() == 2U);
                REQUIRE(rt.headers[0].name == "Content-Type");
                REQUIRE(rt.headers[0].value == "application/json");
                REQUIRE(rt.headers[1].name == "Authorization");
                REQUIRE(rt.headers[1].value.find("X-Matrix") != std::string::npos);
            }
        }
    }
}

SCENARIO("outbound_http_request preserves multiple pinned addresses in order", "[ipc][federation][outbound]")
{
    GIVEN("a request with three distinct pinned IP addresses from server discovery")
    {
        auto original = OutboundRequest{};
        original.method = "GET";
        original.url = "https://matrix.example.com:8448/_matrix/federation/v1/key/server";
        original.pinned_addresses.push_back("198.51.100.1:8448");
        original.pinned_addresses.push_back("198.51.100.2:8448");
        original.pinned_addresses.push_back("198.51.100.3:8448");

        WHEN("it is serialized and deserialized over IPC")
        {
            auto const rt = deserialize_outbound_http_request(serialize_outbound_http_request(original));

            THEN("all three addresses are present and in the original order")
            {
                REQUIRE(rt.pinned_addresses.size() == 3U);
                REQUIRE(rt.pinned_addresses[0] == "198.51.100.1:8448");
                REQUIRE(rt.pinned_addresses[1] == "198.51.100.2:8448");
                REQUIRE(rt.pinned_addresses[2] == "198.51.100.3:8448");
            }
        }
    }
}

SCENARIO("outbound_http_request preserves non-default timeout and max body size configuration",
         "[ipc][federation][outbound]")
{
    GIVEN("a request with custom connect_timeout, total_timeout and max_response_body_bytes")
    {
        auto original = OutboundRequest{};
        original.method = "PUT";
        original.url = "https://matrix.example.com:8448/_matrix/federation/v1/send/txn-1";
        original.connect_timeout_seconds = 15U;
        original.total_timeout_seconds = 90U;
        original.max_response_body_bytes = 1024U * 1024U; // 1 MiB instead of default 16 MiB

        WHEN("it is serialized and deserialized over IPC")
        {
            auto const rt = deserialize_outbound_http_request(serialize_outbound_http_request(original));

            THEN("all three numeric configuration fields are preserved exactly")
            {
                REQUIRE(rt.connect_timeout_seconds == 15U);
                REQUIRE(rt.total_timeout_seconds == 90U);
                REQUIRE(rt.max_response_body_bytes == 1024U * 1024U);
            }
        }
    }
}

SCENARIO("outbound_http_request tolerates an empty body with no headers or pinned addresses",
         "[ipc][federation][outbound]")
{
    GIVEN("a bare request with only method and URL populated")
    {
        auto original = OutboundRequest{};
        original.method = "DELETE";
        original.url = "https://matrix.example.com:8448/_matrix/federation/v1/send/txn-empty";

        WHEN("it is serialized and deserialized over IPC")
        {
            auto const rt = deserialize_outbound_http_request(serialize_outbound_http_request(original));

            THEN("method and URL are preserved and all optional collections remain empty")
            {
                REQUIRE(rt.method == "DELETE");
                REQUIRE(rt.url == original.url);
                REQUIRE(rt.body.empty());
                REQUIRE(rt.headers.empty());
                REQUIRE(rt.pinned_addresses.empty());
            }
        }
    }
}

SCENARIO("outbound_http_request escapes JSON-hostile characters in the URL", "[ipc][federation][outbound]")
{
    GIVEN("a URL that contains ampersands, equals signs and percent-encoded sequences")
    {
        auto original = OutboundRequest{};
        original.method = "GET";
        // Query-parameter URL that would corrupt naive JSON string assembly
        original.url = "https://matrix.example.com:8448/_matrix/federation/v1/query/profile"
                       "?user_id=%40alice%3Aexample.com&field=name&field=avatar_url";
        original.pinned_addresses.push_back("198.51.100.1:8448");

        WHEN("it is serialized and deserialized over IPC")
        {
            auto const rt = deserialize_outbound_http_request(serialize_outbound_http_request(original));

            THEN("the URL is byte-identical to the original after the round-trip")
            {
                REQUIRE(rt.url == original.url);
            }
        }
    }
}

// --- outbound_http_response frames -----------------------------------------------

SCENARIO("outbound_http_response round-trips a successful 200 response", "[ipc][federation][outbound]")
{
    GIVEN("a successful 200 response carrying a JSON body")
    {
        auto original = OutboundResult{};
        original.ok = true;
        original.response.status = 200U;
        original.response.body = R"({"origin":"remote.example","pdus":[]})";
        original.error = OutboundError::none;

        WHEN("it is serialized and deserialized over IPC")
        {
            auto const rt = deserialize_outbound_http_response(serialize_outbound_http_response(original));

            THEN("ok is true, HTTP status is 200, body is preserved, and error code is none")
            {
                REQUIRE(rt.ok);
                REQUIRE(rt.response.status == 200U);
                REQUIRE(rt.response.body == original.response.body);
                REQUIRE(rt.error == OutboundError::none);
            }
        }
    }
}

SCENARIO("outbound_http_response round-trips a network failure with error detail", "[ipc][federation][outbound]")
{
    GIVEN("a failed result indicating the remote server was unreachable")
    {
        auto original = OutboundResult{};
        original.ok = false;
        original.response.status = 0U;
        original.error = OutboundError::connection_failed;
        original.error_detail = "connect() refused by 198.51.100.1:8448";

        WHEN("it is serialized and deserialized over IPC")
        {
            auto const rt = deserialize_outbound_http_response(serialize_outbound_http_response(original));

            THEN("ok is false, error_detail is preserved, and the specific error code survives")
            {
                REQUIRE_FALSE(rt.ok);
                REQUIRE(rt.error_detail == original.error_detail);
                REQUIRE(rt.error == OutboundError::connection_failed);
            }
        }
    }
}

SCENARIO("outbound_http_response round-trips a non-2xx response that was received without transport error",
         "[ipc][federation][outbound]")
{
    GIVEN("a 403 Forbidden response where the HTTP exchange itself succeeded")
    {
        auto original = OutboundResult{};
        original.ok = true;
        original.response.status = 403U;
        original.response.body = R"({"errcode":"M_FORBIDDEN","error":"You are not allowed to join this room."})";
        original.error = OutboundError::none;

        WHEN("it is serialized and deserialized over IPC")
        {
            auto const rt = deserialize_outbound_http_response(serialize_outbound_http_response(original));

            THEN("ok is true, status is 403, body is preserved, and error code is none")
            {
                REQUIRE(rt.ok);
                REQUIRE(rt.response.status == 403U);
                REQUIRE(rt.response.body == original.response.body);
                REQUIRE(rt.error == OutboundError::none);
            }
        }
    }
}

SCENARIO("outbound_http_response preserves distinct OutboundError variants after deserialization",
         "[ipc][federation][outbound]")
{
    GIVEN("failed results with different specific error codes")
    {
        auto timeout_result = OutboundResult{};
        timeout_result.ok = false;
        timeout_result.error = OutboundError::timeout;
        timeout_result.error_detail = "request timed out after 60s";

        auto tls_result = OutboundResult{};
        tls_result.ok = false;
        tls_result.error = OutboundError::tls_verification_failed;
        tls_result.error_detail = "certificate verification failed";

        WHEN("a timeout result is serialized and deserialized")
        {
            auto const rt = deserialize_outbound_http_response(serialize_outbound_http_response(timeout_result));

            THEN("the error code stays timeout and error_detail is preserved")
            {
                REQUIRE_FALSE(rt.ok);
                REQUIRE(rt.error == OutboundError::timeout);
                REQUIRE(rt.error_detail == timeout_result.error_detail);
            }
        }

        WHEN("a TLS failure result is serialized and deserialized")
        {
            auto const rt = deserialize_outbound_http_response(serialize_outbound_http_response(tls_result));

            THEN("the error code stays tls_verification_failed")
            {
                REQUIRE_FALSE(rt.ok);
                REQUIRE(rt.error == OutboundError::tls_verification_failed);
                REQUIRE(rt.error_detail == tls_result.error_detail);
            }
        }
    }
}

SCENARIO("outbound_http_response round-trips a body at the default max_response_body_bytes size without "
         "busting the IPC frame cap",
         "[ipc][federation][outbound][regression]")
{
    // Regression for issue #342: joining a large room's send_join response can
    // legitimately reach OutboundRequest::max_response_body_bytes (16 MiB by
    // default — the full room state for a large room). Before the frame body
    // switched to base64, embedding it via raw JSON-string escaping doubled
    // every quote/backslash byte; a quote-dense JSON payload of that size
    // pushed the serialized frame past the (then-equal) 16 MiB IPC frame cap,
    // so WorkerPool::send_outbound_request saw the frame silently dropped and
    // the join failed with a bare IPC timeout even though the remote server
    // had already answered successfully.
    GIVEN("a 200 response body at the default max_response_body_bytes size, dense with JSON metacharacters")
    {
        auto const max_body = OutboundRequest{}.max_response_body_bytes;
        // Alternating quote/backslash pairs are the worst case for JSON-string
        // escaping (every byte doubles) and representative of the quote
        // density in real Matrix event JSON (repeated key/value framing).
        auto body = std::string{};
        body.reserve(max_body);
        while (body.size() < max_body)
        {
            body += "\"\\";
        }
        body.resize(max_body);

        auto original = OutboundResult{};
        original.ok = true;
        original.response.status = 200U;
        original.response.body = body;
        original.error = OutboundError::none;

        WHEN("it is serialized for IPC")
        {
            auto const serialized = serialize_outbound_http_response(original);

            THEN("the serialized frame stays within the IPC frame cap")
            {
                REQUIRE(serialized.size() <= kIpcMaxFrameBytes);
            }

            AND_THEN("the body round-trips byte-for-byte")
            {
                auto const rt = deserialize_outbound_http_response(serialized);
                REQUIRE(rt.ok);
                REQUIRE(rt.response.body == original.response.body);
                REQUIRE(rt.response.body.size() == max_body);
            }
        }
    }
}

SCENARIO("room_sync notification carries the room_id and is tagged as a notification, not a request",
         "[ipc][federation][notification]")
{
    GIVEN("a room_id")
    {
        auto const room_id = std::string{"!BUVBUduhTRUAsl7_0IMUes5lNKNMTw0d7B4cTRffhGI"};

        WHEN("a room_sync notification is serialized")
        {
            auto const serialized = serialize_room_sync_notification(room_id, 7U);

            THEN("the type, room_id and generation fields round-trip through the shared JSON helpers")
            {
                REQUIRE(ipc_json_get_str(serialized, "type") == "room_sync");
                REQUIRE(ipc_json_get_str(serialized, "room_id") == room_id);
                REQUIRE(merovingian::ipc::ipc_json_get_u64(serialized, "generation") == 7U);
            }
        }
    }

    GIVEN("a room_id containing characters that require JSON escaping")
    {
        auto const room_id = std::string{"!has\"quote\\and\nnewline:example.org"};

        WHEN("a room_sync notification is serialized")
        {
            auto const serialized = serialize_room_sync_notification(room_id, 0U);

            THEN("the room_id round-trips exactly, proving it was escaped rather than interpolated raw")
            {
                REQUIRE(ipc_json_get_str(serialized, "room_id") == room_id);
            }
        }
    }
}

SCENARIO("room_sync_result notification carries room_id, state and generation", "[ipc][federation][notification]")
{
    GIVEN("a room_id, state and generation")
    {
        auto const room_id = std::string{"!BUVBUduhTRUAsl7_0IMUes5lNKNMTw0d7B4cTRffhGI"};

        WHEN("a successful room_sync_result is serialized")
        {
            auto const serialized = serialize_room_sync_result(room_id, "ok", 42U);

            THEN("the type, room_id, state and generation round-trip")
            {
                REQUIRE(ipc_json_get_str(serialized, "type") == "room_sync_result");
                REQUIRE(ipc_json_get_str(serialized, "room_id") == room_id);
                REQUIRE(ipc_json_get_str(serialized, "state") == "ok");
                REQUIRE(ipc_json_get_u64(serialized, "generation") == 42U);
            }
        }

        WHEN("a failed room_sync_result is serialized")
        {
            auto const serialized = serialize_room_sync_result(room_id, "failed", 0U);

            THEN("the state round-trips as failed")
            {
                REQUIRE(ipc_json_get_str(serialized, "state") == "failed");
                REQUIRE(ipc_json_get_u64(serialized, "generation") == 0U);
            }
        }
    }
}

// F-35 and F-08 (security audit run 2, ADR-0321): a frame this process produces is always valid
// UTF-8, because the peer's parser rejects the whole frame otherwise.
SCENARIO("ipc_json_str never emits invalid UTF-8", "[ipc][federation][json][f35][utf8]")
{
    GIVEN("strings holding each kind of invalid UTF-8 sequence")
    {
        auto const lone_continuation = std::string{"a\x80z"};
        auto const lead_without_tail = std::string{"a\xC3z"};
        auto const lone_ff = std::string{"\xFF"};
        auto const overlong = std::string{"\xC0\x80"};
        auto const surrogate = std::string{"\xED\xA0\x80"};
        auto const beyond_unicode = std::string{"\xF4\x90\x80\x80"};
        auto const truncated_at_end = std::string{"ok\xE2\x82"};

        WHEN("each is escaped for an IPC frame")
        {
            THEN("the escaped string is valid UTF-8 and parses inside a JSON document")
            {
                for (auto const* raw : {&lone_continuation, &lead_without_tail, &lone_ff, &overlong, &surrogate,
                                        &beyond_unicode, &truncated_at_end})
                {
                    auto const document = std::string{R"({"v":)"} + ipc_json_str(*raw) + "}";
                    REQUIRE(merovingian::canonicaljson::utf8_is_valid(document));
                    REQUIRE(merovingian::canonicaljson::parse_json(document).error ==
                            merovingian::canonicaljson::ParseError::none);
                }
            }
            AND_THEN("the valid characters around the bad bytes survive")
            {
                REQUIRE(ipc_json_get_str(std::string{R"({"v":)"} + ipc_json_str(lone_continuation) + "}", "v")
                            .starts_with("a"));
                REQUIRE(ipc_json_get_str(std::string{R"({"v":)"} + ipc_json_str(lone_continuation) + "}", "v")
                            .ends_with("z"));
            }
            AND_THEN("each bad byte becomes one replacement character, wherever it falls")
            {
                auto const replacement = std::string{"\xEF\xBF\xBD"};
                REQUIRE(ipc_json_str(lead_without_tail) == "\"a" + replacement + "z\"");
                REQUIRE(ipc_json_str(lone_ff) == "\"" + replacement + "\"");
                REQUIRE(ipc_json_str(truncated_at_end) == "\"ok" + replacement + replacement + "\"");
            }
        }
    }

    GIVEN("a string where characters to escape follow a multi-byte character and a bad byte")
    {
        auto const raw = std::string{"\xE2\x82\xAC\"\xFF\n"};

        WHEN("it is escaped for an IPC frame")
        {
            auto const escaped = ipc_json_str(raw);

            THEN("the character is copied whole and the bytes after it are each handled once")
            {
                REQUIRE(escaped == "\"\xE2\x82\xAC\\\"\xEF\xBF\xBD\\n\"");
            }
        }
    }

    GIVEN("a string of valid multi-byte UTF-8")
    {
        auto const raw = std::string{"caf\xC3\xA9 \xE2\x82\xAC \xF0\x9F\x98\x80"};

        WHEN("it is escaped for an IPC frame and read back")
        {
            auto const back = ipc_json_get_str(std::string{R"({"v":)"} + ipc_json_str(raw) + "}", "v");

            THEN("it is unchanged")
            {
                REQUIRE(back == raw);
            }
        }
    }
}

SCENARIO("fed_request frame carries non-UTF-8 request bytes losslessly and as valid UTF-8",
         "[ipc][federation][frame][f35][utf8]")
{
    GIVEN("a request whose target, header value and body hold bytes that are not UTF-8")
    {
        auto original = LocalHttpRequest{};
        original.method = "PUT";
        original.target = std::string{"/_matrix/federation/v1/send/t?x="} + static_cast<char>(0xFF);
        original.headers.push_back({"X-Pad", std::string{"a"} + static_cast<char>(0xFF) + "b"});
        original.headers.push_back({"Content-Type", "application/json"});
        original.body = std::string{"{\"k\":\""} + static_cast<char>(0xC0) + static_cast<char>(0x80) + "\"}";
        original.remote_addr = "203.0.113.1";

        WHEN("it is serialized")
        {
            auto const serialized = serialize_fed_request(original);

            THEN("the frame is valid UTF-8 JSON the peer's parser accepts")
            {
                REQUIRE(merovingian::canonicaljson::utf8_is_valid(serialized));
                REQUIRE(merovingian::canonicaljson::parse_json(serialized).error ==
                        merovingian::canonicaljson::ParseError::none);
            }
            AND_THEN("deserializing returns every byte exactly")
            {
                auto const back = read_worker_request(serialized).fed_request;
                REQUIRE(back.target == original.target);
                REQUIRE(back.body == original.body);
                REQUIRE(back.headers.size() == 2U);
                REQUIRE(back.headers[0].value == original.headers[0].value);
                REQUIRE(back.headers[1].value == "application/json");
            }
        }
    }

    GIVEN("a request whose fields are all valid UTF-8")
    {
        auto original = LocalHttpRequest{};
        original.method = "GET";
        original.target = "/_matrix/federation/v1/version";
        original.body = "caf\xC3\xA9";

        WHEN("it is serialized")
        {
            auto const serialized = serialize_fed_request(original);

            THEN("the fields stay plain JSON strings, not a second encoding")
            {
                REQUIRE(serialized.find("_b64") == std::string::npos);
                REQUIRE(read_worker_request(serialized).fed_request.body == original.body);
            }
        }
    }
}

// ADR-0910. The worker's channel has read the frame once when it hands it over, and another thread can take the memory
// since. The request then came out empty, and the other server got a 404, or no answer until its timeout.
SCENARIO("A request frame that there is no memory to read is told from one that says nothing", "[ipc][memory-gate]")
{
    GIVEN("a signed request with a body of 6 MiB")
    {
        auto original = LocalHttpRequest{};
        original.method = "PUT";
        original.target = "/_matrix/federation/v1/send/1";
        original.body = std::string(std::size_t{6U} * 1024U * 1024U, 'x');
        auto const serialized = serialize_fed_request(original);
        auto held = std::optional<merovingian::core::ParseMemoryPermit>{};

        WHEN("other documents hold the parse memory, and then not")
        {
            REQUIRE(merovingian::tests::take_free_parse_memory(held));
            auto const refused = read_worker_request(serialized);
            held.reset();
            auto const read = read_worker_request(serialized);

            THEN("the refusal is said, and the request is read when there is memory")
            {
                REQUIRE(refused.memory_refused);
                REQUIRE(refused.type.empty());
                REQUIRE_FALSE(read.memory_refused);
                REQUIRE(read.type == "fed_request");
                REQUIRE(read.fed_request.target == original.target);
                REQUIRE(read.fed_request.body == original.body);
            }
        }

        WHEN("a frame is no JSON, or of another type")
        {
            auto const broken = read_worker_request("{");
            auto const other = read_worker_request(R"({"type":"shutdown","method":"GET"})");

            THEN("neither is a refusal, and only a request's fields are read")
            {
                REQUIRE_FALSE(broken.memory_refused);
                REQUIRE(broken.type.empty());
                REQUIRE_FALSE(other.memory_refused);
                REQUIRE(other.type == "shutdown");
                REQUIRE(other.fed_request.method.empty());
            }
        }
    }
}
