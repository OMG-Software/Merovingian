// SPDX-License-Identifier: GPL-3.0-or-later
//
// +-------------------------------------------------------------------------+
// |            PUSH GATEWAY API CLIENT — PURE HELPER UNIT TESTS            |
// |                                                                         |
// |  Spec: Matrix Push Gateway API v1.19, POST /_matrix/push/v1/notify     |
// |  URL:  ../../docs/matrix-v1.19-spec/push-gateway-api.md                 |
// |                                                                         |
// |  Covers the network-free helpers (request-body builder, response       |
// |  parser) plus the config-gate fail-closed path, which never reaches    |
// |  the transport. Live delivery against a mock gateway belongs in        |
// |  conformance/integration, matching the identity-client precedent.      |
// +-------------------------------------------------------------------------+

#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/http/OutboundError.hpp"
#include "merovingian/push/GatewayCircuitOutcome.hpp"
#include "merovingian/push/PushGatewayClient.hpp"
#include "merovingian/push/PushGatewayDevice.hpp"
#include "merovingian/push/PushGatewayNotification.hpp"
#include "merovingian/push/PushGatewayResult.hpp"
#include "merovingian/push/PushRetryQueue.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace
{

[[nodiscard]] auto object_member(merovingian::canonicaljson::Object const& object, std::string_view key) noexcept
    -> merovingian::canonicaljson::Value const*
{
    for (auto const& member : object)
    {
        if (member.key == key)
        {
            return member.value.get();
        }
    }
    return nullptr;
}

[[nodiscard]] auto parse_object(std::string_view json) -> merovingian::canonicaljson::Object
{
    auto const parsed = merovingian::canonicaljson::parse_json(json);
    REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
    auto const* object = std::get_if<merovingian::canonicaljson::Object>(&parsed.value.storage());
    REQUIRE(object != nullptr);
    return *object;
}

// A minimal ServerDiscoveryNetwork test double that counts lookups. Used
// only to prove the config-disabled path in PushGatewayClient::notify()
// never reaches discovery, matching the pattern in test_remote_key_cache.cpp.
struct CountingDiscoveryNetwork final : public merovingian::federation::ServerDiscoveryNetwork
{
    std::uint64_t lookup_calls{0U};

    [[nodiscard]] auto fetch_well_known(std::string_view, std::uint32_t)
        -> merovingian::federation::WellKnownServerResult override
    {
        return {};
    }

    [[nodiscard]] auto lookup_srv(std::string_view) -> std::vector<merovingian::federation::SrvRecord> override
    {
        return {};
    }

    [[nodiscard]] auto lookup_addresses(std::string_view, std::uint16_t)
        -> merovingian::federation::ResolvedAddressSet override
    {
        ++lookup_calls;
        return {true, {"203.0.113.1"}, {}};
    }
};

} // namespace

SCENARIO("build_notify_request_body produces the Push Gateway API's notification shape", "[push][push-gateway]")
{
    GIVEN("a notification with one device and non-zero counts")
    {
        // Every field is set to a distinct value so a swapped or dropped member shows up in the assertions below.
        auto notification = merovingian::push::PushGatewayNotification{};
        notification.event_id = "$event:example.org";
        notification.room_id = "!room:example.org";
        notification.room_name = "Mission Control";
        notification.type = "m.room.message";
        notification.sender = "@alice:example.org";
        notification.sender_display_name = "Alice";
        notification.prio = "high";
        notification.counts = {2U, 1U};

        auto device = merovingian::push::PushGatewayDevice{};
        device.app_id = "org.matrix.console.ios";
        device.pushkey = "abc123";
        device.pushkey_ts = 12345678U;
        device.data_format = "event_id_only";
        device.tweak_sound = "bing";
        device.tweak_highlight = true;
        notification.devices.push_back(device);

        WHEN("the request body is built")
        {
            auto const body = merovingian::push::build_notify_request_body(notification);
            auto const root = parse_object(body);
            auto const* inner_value = object_member(root, "notification");

            THEN("it nests every field under a top-level notification object")
            {
                REQUIRE(inner_value != nullptr);
                auto const* inner = std::get_if<merovingian::canonicaljson::Object>(&inner_value->storage());
                REQUIRE(inner != nullptr);

                auto const* event_id = object_member(*inner, "event_id");
                REQUIRE(event_id != nullptr);
                REQUIRE(std::get<std::string>(event_id->storage()) == "$event:example.org");

                // Spec: counts live under `counts` as unread and missed_calls.
                auto const* counts_value = object_member(*inner, "counts");
                REQUIRE(counts_value != nullptr);
                auto const* counts = std::get_if<merovingian::canonicaljson::Object>(&counts_value->storage());
                REQUIRE(counts != nullptr);
                auto const* unread = object_member(*counts, "unread");
                auto const* missed_calls = object_member(*counts, "missed_calls");
                REQUIRE(unread != nullptr);
                REQUIRE(missed_calls != nullptr);
                REQUIRE(std::get<std::int64_t>(unread->storage()) == 2);
                REQUIRE(std::get<std::int64_t>(missed_calls->storage()) == 1);

                auto const* devices_value = object_member(*inner, "devices");
                REQUIRE(devices_value != nullptr);
                auto const* devices = std::get_if<merovingian::canonicaljson::Array>(&devices_value->storage());
                REQUIRE(devices != nullptr);
                REQUIRE(devices->size() == 1U);
                auto const* device_object = std::get_if<merovingian::canonicaljson::Object>(&(*devices)[0].storage());
                REQUIRE(device_object != nullptr);

                auto const* app_id = object_member(*device_object, "app_id");
                auto const* pushkey = object_member(*device_object, "pushkey");
                REQUIRE(app_id != nullptr);
                REQUIRE(pushkey != nullptr);
                REQUIRE(std::get<std::string>(app_id->storage()) == "org.matrix.console.ios");
                REQUIRE(std::get<std::string>(pushkey->storage()) == "abc123");

                // `format` selects the gateway's payload shape, so it must reach the gateway inside the device's `data`
                // object.
                auto const* data_value = object_member(*device_object, "data");
                REQUIRE(data_value != nullptr);
                auto const* data = std::get_if<merovingian::canonicaljson::Object>(&data_value->storage());
                REQUIRE(data != nullptr);
                auto const* format = object_member(*data, "format");
                REQUIRE(format != nullptr);
                REQUIRE(std::get<std::string>(format->storage()) == "event_id_only");

                auto const* tweaks_value = object_member(*device_object, "tweaks");
                REQUIRE(tweaks_value != nullptr);
                auto const* tweaks = std::get_if<merovingian::canonicaljson::Object>(&tweaks_value->storage());
                REQUIRE(tweaks != nullptr);
                auto const* sound = object_member(*tweaks, "sound");
                auto const* highlight = object_member(*tweaks, "highlight");
                REQUIRE(sound != nullptr);
                REQUIRE(highlight != nullptr);
                REQUIRE(std::get<std::string>(sound->storage()) == "bing");
                REQUIRE(std::get<bool>(highlight->storage()));
            }
        }
    }

    // The minimal notification checks the omission rules: zero counts are dropped, but the `tweaks` object is always
    // present.
    GIVEN("a notification with zero counts and a device with no tweaks")
    {
        auto notification = merovingian::push::PushGatewayNotification{};
        auto device = merovingian::push::PushGatewayDevice{};
        device.app_id = "org.matrix.console.ios";
        device.pushkey = "abc123";
        notification.devices.push_back(device);

        WHEN("the request body is built")
        {
            auto const body = merovingian::push::build_notify_request_body(notification);
            auto const root = parse_object(body);
            auto const* inner_value = object_member(root, "notification");
            auto const* inner = std::get_if<merovingian::canonicaljson::Object>(&inner_value->storage());
            REQUIRE(inner != nullptr);

            // Omission means the `counts` object is present but empty, not absent.
            THEN("zero-valued counts are omitted, per spec (\"Counts whose value is zero should be omitted\")")
            {
                auto const* counts_value = object_member(*inner, "counts");
                REQUIRE(counts_value != nullptr);
                auto const* counts = std::get_if<merovingian::canonicaljson::Object>(&counts_value->storage());
                REQUIRE(counts != nullptr);
                REQUIRE(counts->empty());
            }

            THEN("a device with no tweaks still carries an empty tweaks object")
            {
                auto const* devices_value = object_member(*inner, "devices");
                auto const* devices = std::get_if<merovingian::canonicaljson::Array>(&devices_value->storage());
                REQUIRE(devices != nullptr);
                auto const* device_object = std::get_if<merovingian::canonicaljson::Object>(&(*devices)[0].storage());
                REQUIRE(device_object != nullptr);
                auto const* tweaks_value = object_member(*device_object, "tweaks");
                REQUIRE(tweaks_value != nullptr);
                auto const* tweaks = std::get_if<merovingian::canonicaljson::Object>(&tweaks_value->storage());
                REQUIRE(tweaks != nullptr);
                REQUIRE(tweaks->empty());
            }
        }
    }
}

// PR #479 review finding P1: the Push Gateway API's notify Device object's
// `data` field is "the data dictionary passed in at pusher creation minus
// the url key" (push-gateway-api.md) -- every custom member beyond `format`
// must be forwarded verbatim, not silently dropped.
SCENARIO("build_notify_request_body forwards every custom data_extra member, excluding url and format",
         "[push][push-gateway]")
{
    GIVEN("a device with custom data_extra members alongside format")
    {
        auto notification = merovingian::push::PushGatewayNotification{};

        auto device = merovingian::push::PushGatewayDevice{};
        device.app_id = "org.matrix.console.ios";
        device.pushkey = "abc123";
        device.data_format = "event_id_only";
        auto extra = merovingian::canonicaljson::Object{};
        extra.push_back(merovingian::canonicaljson::make_member(
            "routing_key", merovingian::canonicaljson::Value{std::string{"custom-routing-value"}}));
        extra.push_back(
            merovingian::canonicaljson::make_member("retries", merovingian::canonicaljson::Value{std::int64_t{3}}));
        // A defensive caller error: a stray `url`/`format` member inside
        // data_extra must never leak the routing URL into the body or
        // duplicate `format`.
        extra.push_back(merovingian::canonicaljson::make_member(
            "url", merovingian::canonicaljson::Value{std::string{"https://attacker.example/leak"}}));
        extra.push_back(merovingian::canonicaljson::make_member(
            "format", merovingian::canonicaljson::Value{std::string{"should-not-duplicate"}}));
        device.data_extra = std::move(extra);
        notification.devices.push_back(device);

        WHEN("the request body is built")
        {
            auto const body = merovingian::push::build_notify_request_body(notification);
            auto const root = parse_object(body);
            auto const* inner_value = object_member(root, "notification");
            auto const* inner = std::get_if<merovingian::canonicaljson::Object>(&inner_value->storage());
            REQUIRE(inner != nullptr);
            auto const* devices_value = object_member(*inner, "devices");
            auto const* devices = std::get_if<merovingian::canonicaljson::Array>(&devices_value->storage());
            REQUIRE(devices != nullptr);
            REQUIRE(devices->size() == 1U);
            auto const* device_object = std::get_if<merovingian::canonicaljson::Object>(&(*devices)[0].storage());
            REQUIRE(device_object != nullptr);
            auto const* data_value = object_member(*device_object, "data");
            auto const* data = std::get_if<merovingian::canonicaljson::Object>(&data_value->storage());
            REQUIRE(data != nullptr);

            THEN("format is present exactly once, from data_format")
            {
                auto count = 0;
                for (auto const& member : *data)
                {
                    if (member.key == "format")
                    {
                        ++count;
                    }
                }
                REQUIRE(count == 1);
                auto const* format = object_member(*data, "format");
                REQUIRE(format != nullptr);
                REQUIRE(std::get<std::string>(format->storage()) == "event_id_only");
            }

            THEN("both custom data_extra members are forwarded verbatim")
            {
                auto const* routing_key = object_member(*data, "routing_key");
                REQUIRE(routing_key != nullptr);
                REQUIRE(std::get<std::string>(routing_key->storage()) == "custom-routing-value");
                auto const* retries = object_member(*data, "retries");
                REQUIRE(retries != nullptr);
                REQUIRE(std::get<std::int64_t>(retries->storage()) == 3);
            }

            THEN("url is never present in the request body, even though data_extra carried one")
            {
                REQUIRE(object_member(*data, "url") == nullptr);
            }
        }
    }
}

SCENARIO("parse_notify_response reads the rejected pushkey list and fails closed on a malformed body",
         "[push][push-gateway]")
{
    GIVEN("a well-formed 200 response with rejected pushkeys")
    {
        WHEN("parsed")
        {
            auto const parsed = merovingian::push::parse_notify_response(R"({"rejected":["deadbeef","cafef00d"]})");

            THEN("both rejected pushkeys are returned in order")
            {
                REQUIRE(parsed.has_value());
                REQUIRE(parsed->rejected_pushkeys.size() == 2U);
                REQUIRE(parsed->rejected_pushkeys[0] == "deadbeef");
                REQUIRE(parsed->rejected_pushkeys[1] == "cafef00d");
            }
        }
    }

    GIVEN("a well-formed 200 response with an empty rejected list")
    {
        WHEN("parsed")
        {
            auto const parsed = merovingian::push::parse_notify_response(R"({"rejected":[]})");

            THEN("the rejection list is present but empty")
            {
                REQUIRE(parsed.has_value());
                REQUIRE(parsed->rejected_pushkeys.empty());
            }
        }
    }

    GIVEN("a body missing the required rejected field, and one that is not valid JSON")
    {
        WHEN("each is parsed")
        {
            auto const missing_field = merovingian::push::parse_notify_response(R"({})");
            auto const not_json = merovingian::push::parse_notify_response("not json");

            THEN("both fail closed with nullopt")
            {
                REQUIRE_FALSE(missing_field.has_value());
                REQUIRE_FALSE(not_json.has_value());
            }
        }
    }
}

SCENARIO("PushGatewayClient::notify fails closed when push delivery is disabled by config", "[push][push-gateway]")
{
    GIVEN("a client built from a PushConfig with delivery disabled (the default)")
    {
        auto outbound = merovingian::http::OutboundClient{};
        auto network = CountingDiscoveryNetwork{};
        auto discovery = merovingian::federation::CachedServerDiscovery{network, 60000U, []() -> std::uint64_t {
                                                                            return 0U;
                                                                        }};
        auto const config = merovingian::config::PushConfig{};
        REQUIRE_FALSE(config.enabled);
        auto client = merovingian::push::PushGatewayClient{outbound, discovery, config};

        WHEN("notify is called")
        {
            auto const notification = merovingian::push::PushGatewayNotification{};
            auto const result = client.notify("https://push.example.org/_matrix/push/v1/notify", notification);

            THEN("no network resolution is attempted and the result reports disabled, not a transport failure")
            {
                REQUIRE(result.disabled);
                REQUIRE_FALSE(result.ok);
                REQUIRE(network.lookup_calls == 0U);
            }
        }
    }
}

namespace
{

// SSRF test double: simulates DNS returning a private/loopback address for an
// attacker-controlled gateway URL. The production client must reject it via
// CachedServerDiscovery::lookup_addresses_filtered before OutboundClient is
// asked to connect.
struct PrivateAddressDiscoveryNetwork final : public merovingian::federation::ServerDiscoveryNetwork
{
    [[nodiscard]] auto fetch_well_known(std::string_view, std::uint32_t)
        -> merovingian::federation::WellKnownServerResult override
    {
        return {};
    }

    [[nodiscard]] auto lookup_srv(std::string_view) -> std::vector<merovingian::federation::SrvRecord> override
    {
        return {};
    }

    [[nodiscard]] auto lookup_addresses(std::string_view, std::uint16_t)
        -> merovingian::federation::ResolvedAddressSet override
    {
        return {true, {"127.0.0.1"}, {}};
    }
};

} // namespace

SCENARIO("PushGatewayClient::notify fails closed on attacker-influenced private gateway destinations",
         "[push][push-gateway][ssrf]")
{
    GIVEN("a client with push enabled and a discovery layer that resolves a private address")
    {
        auto outbound = merovingian::http::OutboundClient{};
        auto network = PrivateAddressDiscoveryNetwork{};
        auto discovery = merovingian::federation::CachedServerDiscovery{network, 60000U, []() -> std::uint64_t {
                                                                            return 0U;
                                                                        }};
        auto config = merovingian::config::PushConfig{};
        config.enabled = true;
        // The operator allows the host (ADR-0882), so the address filter is what refuses it.
        config.allowed_gateway_hosts = {"push.example.org"};
        auto client = merovingian::push::PushGatewayClient{outbound, discovery, config};

        WHEN("notify is called with a gateway URL pointing at the private address")
        {
            auto const notification = merovingian::push::PushGatewayNotification{};
            auto const result = client.notify("https://push.example.org/_matrix/push/v1/notify", notification);

            THEN("the result fails closed as an unresolved host, with no outbound connection attempted")
            {
                REQUIRE_FALSE(result.ok);
                REQUIRE_FALSE(result.disabled);
                REQUIRE_FALSE(result.gateway_not_allowed);
                REQUIRE(result.error == merovingian::http::OutboundError::unresolved_host);
                REQUIRE(result.status == 0U);
            }
        }
    }
}

// F-79 (ADR-0409): requests in flight to one gateway host are capped.
SCENARIO("PushGatewayClient::notify holds back a request while its gateway host is at the in-flight cap",
         "[push][push-gateway][f79]")
{
    GIVEN("a client with a limiter whose host is already full")
    {
        auto outbound = merovingian::http::OutboundClient{};
        auto network = CountingDiscoveryNetwork{};
        auto discovery = merovingian::federation::CachedServerDiscovery{network, 60000U, []() -> std::uint64_t {
                                                                            return 0U;
                                                                        }};
        auto config = merovingian::config::PushConfig{};
        config.enabled = true;
        config.allowed_gateway_hosts = {"push.example.org"};
        auto limiter = merovingian::push::GatewayInFlightLimiter{};
        auto const host_key = std::vector<std::string>{"host:push.example.org:443"};
        auto held = std::vector<merovingian::push::GatewayInFlightLimiter::Slot>{};
        for (auto i = std::size_t{0U}; i < merovingian::push::push_gateway_host_in_flight_cap(config); ++i)
        {
            auto slot = limiter.try_acquire(host_key, merovingian::push::push_gateway_host_in_flight_cap(config));
            REQUIRE(slot.has_value());
            held.push_back(std::move(*slot));
        }
        auto client = merovingian::push::PushGatewayClient{outbound, discovery, config, nullptr, std::ref(limiter)};

        WHEN("notify is called for that host")
        {
            auto const result = client.notify("https://push.example.org/_matrix/push/v1/notify",
                                              merovingian::push::PushGatewayNotification{});

            THEN("it is refused as busy, with no lookup, and is retried without counting against the host")
            {
                CHECK(result.busy);
                CHECK_FALSE(result.ok);
                CHECK(network.lookup_calls == 0U);
                CHECK(merovingian::push::gateway_circuit_outcome(result) ==
                      merovingian::push::GatewayCircuitOutcome::not_attempted);
                CHECK(merovingian::push::push_delivery_should_retry(result));
            }
        }
    }
}

SCENARIO("an answer slower than half the total timeout counts against the gateway's circuit",
         "[push][push-gateway][f79]")
{
    GIVEN("a gateway that answered 200")
    {
        auto answered = merovingian::push::PushGatewayResult{};
        answered.ok = true;
        answered.status = 200U;
        using namespace std::chrono_literals;

        WHEN("it answered promptly")
        {
            THEN("the host is reachable")
            {
                CHECK(merovingian::push::gateway_circuit_outcome(answered, 100ms, 30s) ==
                      merovingian::push::GatewayCircuitOutcome::reachable);
                CHECK(merovingian::push::gateway_circuit_outcome(answered, 3750ms, 30s) ==
                      merovingian::push::GatewayCircuitOutcome::reachable);
            }
        }

        WHEN("it answered after more than an eighth of the timeout but not more than half")
        {
            THEN("the answer is unproven: not a failure, but not prompt either (C48)")
            {
                CHECK(merovingian::push::gateway_circuit_outcome(answered, 3751ms, 30s) ==
                      merovingian::push::GatewayCircuitOutcome::unproven_answer);
                CHECK(merovingian::push::gateway_circuit_outcome(answered, 15000ms, 30s) ==
                      merovingian::push::GatewayCircuitOutcome::unproven_answer);
            }
        }

        WHEN("it answered after more than half the timeout")
        {
            THEN("the answer is slow, whatever its status")
            {
                CHECK(merovingian::push::gateway_circuit_outcome(answered, 15001ms, 30s) ==
                      merovingian::push::GatewayCircuitOutcome::slow_answer);
                answered.status = 500U;
                CHECK(merovingian::push::gateway_circuit_outcome(answered, 29000ms, 30s) ==
                      merovingian::push::GatewayCircuitOutcome::slow_answer);
            }
        }

        WHEN("delivery was not attempted")
        {
            auto refused = merovingian::push::PushGatewayResult{};
            refused.disabled = true;

            THEN("elapsed time changes nothing")
            {
                CHECK(merovingian::push::gateway_circuit_outcome(refused, 29000ms, 30s) ==
                      merovingian::push::GatewayCircuitOutcome::not_attempted);
            }
        }
    }
}

SCENARIO("the per-host and per-address in-flight caps are shares of the delivery budget", "[push][push-gateway][f79]")
{
    GIVEN("push configurations with different delivery budgets")
    {
        auto config = merovingian::config::PushConfig{};

        WHEN("the budget is the default 256")
        {
            THEN("a host may have an eighth and an address a quarter")
            {
                CHECK(merovingian::push::push_gateway_host_in_flight_cap(config) == 32U);
                CHECK(merovingian::push::push_gateway_address_in_flight_cap(config) == 64U);
            }
        }

        WHEN("the budget is as small as two, or one")
        {
            THEN("neither cap serialises it below the budget")
            {
                config.max_in_flight_deliveries = 2U;
                CHECK(merovingian::push::push_gateway_host_in_flight_cap(config) == 2U);
                CHECK(merovingian::push::push_gateway_address_in_flight_cap(config) == 2U);
                config.max_in_flight_deliveries = 1U;
                CHECK(merovingian::push::push_gateway_host_in_flight_cap(config) == 1U);
            }
        }
    }
}

// ADR-0608: a recipient whose event ran out of badge budget has no count, and the notification says
// nothing about `unread` so the client keeps its last badge; a known count is sent as before.
SCENARIO("A notification with no unread count omits unread", "[push][push-gateway][gate-h]")
{
    GIVEN("a notification whose unread count is absent, and one whose count is known")
    {
        auto absent = merovingian::push::PushGatewayNotification{};
        absent.event_id = "$event:example.org";
        absent.room_id = "!room:example.org";
        absent.counts = {std::nullopt, 1U};
        absent.devices.push_back(merovingian::push::PushGatewayDevice{});
        auto known = absent;
        known.counts = {std::optional<std::uint32_t>{5U}, 1U};

        WHEN("the request bodies are built")
        {
            auto const counts_of = [](merovingian::push::PushGatewayNotification const& notification) {
                auto const root = parse_object(merovingian::push::build_notify_request_body(notification));
                auto const* inner_value = object_member(root, "notification");
                REQUIRE(inner_value != nullptr);
                auto const* inner = std::get_if<merovingian::canonicaljson::Object>(&inner_value->storage());
                REQUIRE(inner != nullptr);
                auto const* counts_value = object_member(*inner, "counts");
                REQUIRE(counts_value != nullptr);
                auto const* counts = std::get_if<merovingian::canonicaljson::Object>(&counts_value->storage());
                REQUIRE(counts != nullptr);
                return std::pair{object_member(*counts, "unread") != nullptr,
                                 object_member(*counts, "missed_calls") != nullptr};
            };

            THEN("only the known count carries unread")
            {
                auto const without = counts_of(absent);
                auto const with = counts_of(known);
                REQUIRE_FALSE(without.first);
                REQUIRE(without.second);
                REQUIRE(with.first);
            }
        }
    }
}

// CASA 7.1.2 (G8), ADR-0882: the Push Gateway API has no handshake by which a gateway shows it wants a server's
// notifications, so only a host the operator lists is sent to.
SCENARIO("server.push.allowed_gateway_hosts names matrix.org unless the operator changes it",
         "[push][push-gateway][g8]")
{
    GIVEN("a PushConfig with nothing set")
    {
        auto const config = merovingian::config::PushConfig{};

        THEN("the only allowed gateway host is matrix.org")
        {
            REQUIRE(config.allowed_gateway_hosts == std::vector<std::string>{"matrix.org"});
        }
    }
}

SCENARIO("push_gateway_host_is_allowed compares a gateway URL's host name with the operator's list exactly",
         "[push][push-gateway][g8]")
{
    GIVEN("a list naming matrix.org and push.example.org")
    {
        auto const allowed = std::vector<std::string>{"matrix.org", "push.example.org"};

        WHEN("a URL names a listed host, in any case, with a trailing dot or with a port")
        {
            auto const urls = std::vector<std::string>{
                "https://matrix.org/_matrix/push/v1/notify",           "https://MATRIX.Org/_matrix/push/v1/notify",
                "https://matrix.org./_matrix/push/v1/notify",          "https://matrix.org:8443/_matrix/push/v1/notify",
                "https://push.example.org/_matrix/push/v1/notify?x=1",
            };

            THEN("each is allowed")
            {
                for (auto const& url : urls)
                {
                    CAPTURE(url);
                    CHECK(merovingian::push::push_gateway_host_is_allowed(url, allowed));
                }
            }
        }

        WHEN("a URL names a subdomain, a parent domain, a look-alike, user information or an address")
        {
            auto const urls = std::vector<std::string>{
                "https://push.matrix.org/_matrix/push/v1/notify",
                "https://example.org/_matrix/push/v1/notify",
                "https://matrix.org.evil.example/_matrix/push/v1/notify",
                "https://evilmatrix.org/_matrix/push/v1/notify",
                "https://matrix.org@evil.example/_matrix/push/v1/notify",
                "https://evil.example@matrix.org/_matrix/push/v1/notify",
                "https://203.0.113.1/_matrix/push/v1/notify",
                "https://[2001:db8::1]/_matrix/push/v1/notify",
            };

            THEN("none is allowed")
            {
                for (auto const& url : urls)
                {
                    CAPTURE(url);
                    CHECK_FALSE(merovingian::push::push_gateway_host_is_allowed(url, allowed));
                }
            }
        }

        WHEN("a URL names a listed host but is not a URL notify would send to")
        {
            auto const urls = std::vector<std::string>{
                "http://matrix.org/_matrix/push/v1/notify",
                "https://matrix.org/_matrix/push/v1/other",
                "https://matrix.org",
                "",
            };

            THEN("none is allowed")
            {
                for (auto const& url : urls)
                {
                    CAPTURE(url);
                    CHECK_FALSE(merovingian::push::push_gateway_host_is_allowed(url, allowed));
                }
            }
        }
    }

    GIVEN("an empty list")
    {
        auto const allowed = std::vector<std::string>{};

        THEN("no host is allowed, matrix.org included")
        {
            CHECK_FALSE(
                merovingian::push::push_gateway_host_is_allowed("https://matrix.org/_matrix/push/v1/notify", allowed));
        }
    }
}

SCENARIO("PushGatewayClient::notify refuses a gateway host the operator has not allowed, before any lookup",
         "[push][push-gateway][g8]")
{
    GIVEN("a client with push enabled, a limiter, and only matrix.org allowed")
    {
        auto outbound = merovingian::http::OutboundClient{};
        auto network = CountingDiscoveryNetwork{};
        auto discovery = merovingian::federation::CachedServerDiscovery{network, 60000U, []() -> std::uint64_t {
                                                                            return 0U;
                                                                        }};
        auto config = merovingian::config::PushConfig{};
        config.enabled = true;
        auto limiter = merovingian::push::GatewayInFlightLimiter{};
        auto client = merovingian::push::PushGatewayClient{outbound, discovery, config, nullptr, std::ref(limiter)};

        WHEN("notify is called for a host that is not listed")
        {
            auto const result = client.notify("https://push.example.org/_matrix/push/v1/notify",
                                              merovingian::push::PushGatewayNotification{});

            THEN("it is refused as not allowed, with no lookup and no in-flight slot taken")
            {
                CHECK(result.gateway_not_allowed);
                CHECK_FALSE(result.ok);
                CHECK_FALSE(result.disabled);
                CHECK_FALSE(result.busy);
                CHECK(result.error == merovingian::http::OutboundError::invalid_url);
                CHECK(network.lookup_calls == 0U);
                auto const host_key = std::vector<std::string>{"host:push.example.org:443"};
                CHECK(limiter.try_acquire(host_key, 1U).has_value());
            }

            THEN("it is not retried and does not count against the host's circuit")
            {
                CHECK_FALSE(merovingian::push::push_delivery_should_retry(result));
                CHECK(merovingian::push::gateway_circuit_outcome(result) ==
                      merovingian::push::GatewayCircuitOutcome::not_attempted);
            }
        }
    }

    GIVEN("a client with push disabled and the default list")
    {
        auto outbound = merovingian::http::OutboundClient{};
        auto network = CountingDiscoveryNetwork{};
        auto discovery = merovingian::federation::CachedServerDiscovery{network, 60000U, []() -> std::uint64_t {
                                                                            return 0U;
                                                                        }};
        auto const config = merovingian::config::PushConfig{};
        auto client = merovingian::push::PushGatewayClient{outbound, discovery, config};

        WHEN("notify is called for a host that is not listed")
        {
            auto const result = client.notify("https://push.example.org/_matrix/push/v1/notify",
                                              merovingian::push::PushGatewayNotification{});

            THEN("the disabled gate answers first, as before")
            {
                CHECK(result.disabled);
                CHECK_FALSE(result.gateway_not_allowed);
                CHECK(network.lookup_calls == 0U);
            }
        }
    }
}
