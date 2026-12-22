// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/observability/Observability.hpp"

#include "merovingian/observability/AdminControlSurface.hpp"
#include "merovingian/observability/AdminOperation.hpp"
#include "merovingian/observability/AdminRoute.hpp"
#include "merovingian/observability/AdminRouteMatch.hpp"
#include "merovingian/observability/AdminSurface.hpp"
#include "merovingian/observability/AuditCategory.hpp"
#include "merovingian/observability/AuditLogEvent.hpp"
#include "merovingian/observability/BoundedText.hpp"
#include "merovingian/observability/CorrelationContext.hpp"
#include "merovingian/observability/HealthCheckSnapshot.hpp"
#include "merovingian/observability/HealthStatus.hpp"
#include "merovingian/observability/MetricLabel.hpp"
#include "merovingian/observability/MetricSample.hpp"
#include "merovingian/observability/MetricType.hpp"
#include "merovingian/observability/ObservabilityInternal.hpp"
#include "merovingian/observability/ObservabilitySnapshot.hpp"
#include "merovingian/observability/StructuredLogEvent.hpp"
#include "merovingian/observability/StructuredLogField.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace merovingian::observability
{
namespace
{

    [[nodiscard]] auto starts_with(std::string_view value, std::string_view prefix) noexcept -> bool
    {
        return value.size() >= prefix.size() && value.substr(0U, prefix.size()) == prefix;
    }

    [[nodiscard]] auto public_value(std::string_view value) -> database::BoundValue
    {
        return {std::string{value}, false};
    }

    // An IPv4 address literal in strict dotted-decimal form: four parts of 1 to 3 digits, each at most 255, with no
    // leading zero (so "010.0.0.1" is refused rather than read as octal or decimal).
    [[nodiscard]] auto strict_ipv4(std::string_view text) noexcept -> std::optional<std::array<std::uint8_t, 4U>>
    {
        auto octets = std::array<std::uint8_t, 4U>{};
        for (auto index = std::size_t{0U}; index < octets.size(); ++index)
        {
            auto const end = index + 1U < octets.size() ? text.find('.') : text.size();
            if (end == std::string_view::npos || end == 0U || end > 3U)
            {
                return std::nullopt;
            }
            auto const part = text.substr(0U, end);
            if (part.size() > 1U && part.front() == '0')
            {
                return std::nullopt;
            }
            auto value = 0U;
            for (auto const character : part)
            {
                if (character < '0' || character > '9')
                {
                    return std::nullopt;
                }
                value = (value * 10U) + static_cast<unsigned>(character - '0');
            }
            if (value > 255U)
            {
                return std::nullopt;
            }
            octets[index] = static_cast<std::uint8_t>(value);
            text = end < text.size() ? text.substr(end + 1U) : std::string_view{};
        }
        return octets;
    }

    // Loopback (127.0.0.0/8, ::1), RFC 1918 (10/8, 172.16/12, 192.168/16) or IPv6 unique local (fc00::/7), as an
    // address literal only: never a hostname, a bracketed form, a wildcard or a link-local address.
    [[nodiscard]] auto bind_is_loopback_or_private(std::string const& bind) noexcept -> bool
    {
        if (auto const v4 = strict_ipv4(bind); v4.has_value())
        {
            auto const& o = *v4;
            return o[0] == 127U || o[0] == 10U || (o[0] == 172U && o[1] >= 16U && o[1] <= 31U) ||
                   (o[0] == 192U && o[1] == 168U);
        }
        if (bind.find(':') == std::string::npos)
        {
            return false;
        }
        auto bytes = std::array<unsigned char, 16U>{};
        if (::inet_pton(AF_INET6, bind.c_str(), bytes.data()) != 1)
        {
            return false;
        }
        auto const loopback =
            std::all_of(bytes.begin(), bytes.end() - 1, [](unsigned char b) { return b == 0U; }) && bytes[15] == 1U;
        return loopback || (bytes[0] & 0xFEU) == 0xFCU;
    }

    [[nodiscard]] auto route(std::string method, std::string path_template, AdminOperation operation) -> AdminRoute
    {
        return {
            std::move(method), std::move(path_template), operation, true, {30U, 60U}
        };
    }

    [[nodiscard]] auto status_rank(HealthStatus status) noexcept -> std::uint8_t
    {
        switch (status)
        {
        case HealthStatus::ok:
            return 0U;
        case HealthStatus::degraded:
            return 1U;
        case HealthStatus::failed:
            return 2U;
        }

        return 2U;
    }

    [[nodiscard]] auto worst_status(HealthStatus left, HealthStatus right) noexcept -> HealthStatus
    {
        return status_rank(left) >= status_rank(right) ? left : right;
    }

    [[nodiscard]] auto lower_ascii(std::string_view value) -> std::string
    {
        auto lowered = std::string{};
        lowered.reserve(value.size());
        for (auto const character : value)
        {
            lowered.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(character))));
        }
        return lowered;
    }

    [[nodiscard]] auto contains_sensitive_marker(std::string_view key) -> bool
    {
        auto const lowered = lower_ascii(key);
        // "actor" is deliberately NOT in this list: src/observability/AGENTS.md
        // requires logging user_id/device_id for authenticated request traces,
        // and a blanket key-based rule would redact every legitimate actor
        // value (e.g. "@alice:test"), not just the raw-token misuse #463
        // fixed. That misuse was a handful of call sites passing
        // req.access_token as the actor argument; the fix is those call sites
        // now passing "<unknown>" instead (see audit_events.actor tests in
        // test_security_issues_460_463_flow.cpp), not blinding this field globally.
        if (lowered == "body" || lowered.ends_with("_body") || lowered == "authorization" || lowered == "password" ||
            lowered == "secret" || lowered == "session" || lowered == "token")
        {
            return true;
        }
        for (auto const marker :
             {"access_token", "refresh_token", "password", "secret", "session_token", "signature", "event_content",
              "content_json", "media_bytes", "device_keys", "one_time_keys", "fallback_keys"})
        {
            if (lowered.find(marker) != std::string::npos)
            {
                return true;
            }
        }
        return false;
    }

    [[nodiscard]] auto hex_encode(std::uint64_t value, std::size_t width) -> std::string
    {
        auto output = std::string(width, '0');
        for (auto index = std::size_t{0U}; index < width; ++index)
        {
            auto const nibble = static_cast<unsigned>(value & 0xFU);
            output[width - 1U - index] = static_cast<char>(nibble < 10U ? '0' + nibble : 'a' + (nibble - 10U));
            value >>= 4U;
        }
        return output;
    }

    [[nodiscard]] auto escape_prometheus(std::string_view value) -> std::string
    {
        auto escaped = std::string{};
        escaped.reserve(value.size());
        for (auto const character : value)
        {
            switch (character)
            {
            case '\\':
                escaped += "\\\\";
                break;
            case '"':
                escaped += "\\\"";
                break;
            case '\n':
                escaped += "\\n";
                break;
            default:
                escaped.push_back(character);
                break;
            }
        }
        return escaped;
    }

    [[nodiscard]] auto label_name_is_safe(std::string_view value) noexcept -> bool
    {
        if (value.empty())
        {
            return false;
        }
        return std::ranges::all_of(value, [](char const character) {
            return std::isalnum(static_cast<unsigned char>(character)) != 0 || character == '_' || character == ':';
        });
    }

    [[nodiscard]] auto metric_name_is_safe(std::string_view value) noexcept -> bool
    {
        return label_name_is_safe(value);
    }

    // A query parameter name with its %XX escapes decoded, so `access%5Ftoken` is judged as
    // `access_token`. A malformed escape is kept as written.
    [[nodiscard]] auto decoded_query_name(std::string_view name) -> std::string
    {
        auto const hex_value = [](char const character) -> int {
            if (character >= '0' && character <= '9')
            {
                return character - '0';
            }
            auto const lower = static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
            return lower >= 'a' && lower <= 'f' ? lower - 'a' + 10 : -1;
        };
        auto decoded = std::string{};
        decoded.reserve(name.size());
        auto index = std::size_t{0U};
        while (index < name.size())
        {
            if (name[index] == '%' && index + 2U < name.size())
            {
                auto const high = hex_value(name[index + 1U]);
                auto const low = hex_value(name[index + 2U]);
                if (high >= 0 && low >= 0)
                {
                    // A `%XX` escape: one decoded byte for its three characters.
                    decoded.push_back(static_cast<char>((high << 4) | low));
                    index += 3U;
                    continue;
                }
            }
            decoded.push_back(name[index]);
            ++index;
        }
        return decoded;
    }

    // Whether `path` is an OAuth 2.0 page or endpoint (`oauth/OAuthPaths.hpp`): `/_merovingian/oauth2` and
    // `/_merovingian/account`, each alone or followed by `/`. `[observability][oauth]` in test_observability.cpp holds
    // every path of OAuthPaths.hpp to this. Compared as bytes, as the router matches.
    [[nodiscard]] auto query_is_withheld_from_logs(std::string_view path) noexcept -> bool
    {
        constexpr auto withheld =
            std::array{std::string_view{"/_merovingian/oauth2"}, std::string_view{"/_merovingian/account"}};
        return std::ranges::any_of(withheld, [path](std::string_view prefix) {
            return path.starts_with(prefix) && (path.size() == prefix.size() || path[prefix.size()] == '/');
        });
    }

    [[nodiscard]] auto sanitize_query(std::string_view query) -> std::string
    {
        auto output = std::string{};
        auto remaining = query;
        auto first = true;
        while (!remaining.empty())
        {
            auto const ampersand = remaining.find('&');
            auto const segment = remaining.substr(0U, ampersand);
            auto const equals = segment.find('=');
            auto const key = equals == std::string_view::npos ? segment : segment.substr(0U, equals);
            auto const value = equals == std::string_view::npos ? std::string_view{} : segment.substr(equals + 1U);
            if (!first)
            {
                output.push_back('&');
            }
            first = false;
            output.append(key);
            if (equals != std::string_view::npos)
            {
                output.push_back('=');
                auto const sensitive =
                    contains_sensitive_marker(key) || contains_sensitive_marker(decoded_query_name(key));
                output.append(sensitive ? std::string_view{"<redacted>"} : value);
            }
            if (ampersand == std::string_view::npos)
            {
                break;
            }
            remaining = remaining.substr(ampersand + 1U);
        }
        return output;
    }

} // namespace

namespace detail
{

    auto correlation_slot() noexcept -> std::optional<CorrelationContext>&
    {
        thread_local auto context = std::optional<CorrelationContext>{};
        return context;
    }

} // namespace detail

auto admin_surface_name(AdminSurface surface) noexcept -> char const*
{
    switch (surface)
    {
    case AdminSurface::local_socket:
        return "local_socket";
    case AdminSurface::loopback_http:
        return "loopback_http";
    case AdminSurface::private_https:
        return "private_https";
    }

    return "unknown";
}

auto admin_operation_name(AdminOperation operation) noexcept -> char const*
{
    switch (operation)
    {
    case AdminOperation::health:
        return "health";
    case AdminOperation::metrics:
        return "metrics";
    case AdminOperation::media_metrics:
        return "media_metrics";
    case AdminOperation::audit_query:
        return "audit_query";
    case AdminOperation::account_summary:
        return "account_summary";
    case AdminOperation::account_action:
        return "account_action";
    case AdminOperation::review_action:
        return "review_action";
    case AdminOperation::media_quarantine:
        return "media_quarantine";
    case AdminOperation::media_release:
        return "media_release";
    case AdminOperation::media_remove:
        return "media_remove";
    case AdminOperation::registration_token_list:
        return "registration_token_list";
    case AdminOperation::registration_token_mint:
        return "registration_token_mint";
    case AdminOperation::registration_token_revoke:
        return "registration_token_revoke";
    case AdminOperation::mfa_step_up:
        return "mfa_step_up";
    }

    return "unknown";
}

auto audit_category_name(AuditCategory category) noexcept -> char const*
{
    switch (category)
    {
    case AuditCategory::auth:
        return "auth";
    case AuditCategory::key_lifecycle:
        return "key_lifecycle";
    case AuditCategory::policy:
        return "policy";
    case AuditCategory::moderation:
        return "moderation";
    case AuditCategory::admin:
        return "admin";
    }

    return "unknown";
}

auto audit_category_from_name(std::string_view name) noexcept -> std::optional<AuditCategory>
{
    // Inverse of `audit_category_name`. Used by the audit-filter
    // helper to turn `?category=policy` query parameters into the
    // enum. Unknown names return `std::nullopt` so the caller can
    // return 400 with a clear "unknown audit category: <name>"
    // message rather than silently dropping the request.
    if (name == "auth")
    {
        return AuditCategory::auth;
    }
    if (name == "key_lifecycle")
    {
        return AuditCategory::key_lifecycle;
    }
    if (name == "policy")
    {
        return AuditCategory::policy;
    }
    if (name == "moderation")
    {
        return AuditCategory::moderation;
    }
    if (name == "admin")
    {
        return AuditCategory::admin;
    }
    return std::nullopt;
}

auto health_status_name(HealthStatus status) noexcept -> char const*
{
    switch (status)
    {
    case HealthStatus::ok:
        return "ok";
    case HealthStatus::degraded:
        return "degraded";
    case HealthStatus::failed:
        return "failed";
    }

    return "unknown";
}

auto metric_type_name(MetricType type) noexcept -> char const*
{
    switch (type)
    {
    case MetricType::counter:
        return "counter";
    case MetricType::gauge:
        return "gauge";
    }

    return "gauge";
}

auto admin_surface_is_safe(AdminControlSurface const& surface) noexcept -> bool
{
    if (!surface.enabled)
    {
        return true;
    }
    if (!surface.local_only || !surface.requires_admin_token)
    {
        return false;
    }
    if (surface.surface == AdminSurface::local_socket)
    {
        return surface.bind_address.empty() || starts_with(surface.bind_address, "/run/") ||
               starts_with(surface.bind_address, "/var/run/");
    }
    if (surface.surface == AdminSurface::private_https)
    {
        return surface.tls_required && bind_is_loopback_or_private(surface.bind_address);
    }
    return surface.bind_address == "127.0.0.1" || surface.bind_address == "::1";
}

auto admin_routes() -> std::vector<AdminRoute> const&
{
    static auto const routes = std::vector<AdminRoute>{
        route("GET", "/_merovingian/admin/health", AdminOperation::health),
        route("GET", "/_merovingian/admin/metrics", AdminOperation::metrics),
        route("GET", "/_merovingian/admin/media/metrics", AdminOperation::media_metrics),
        route("GET", "/_merovingian/admin/audit", AdminOperation::audit_query),
        route("GET", "/_merovingian/admin/accounts/{userId}", AdminOperation::account_summary),
        route("POST", "/_merovingian/admin/accounts/{userId}", AdminOperation::account_action),
        route("POST", "/_merovingian/admin/review/{targetType}/{targetId}", AdminOperation::review_action),
        route("POST", "/_merovingian/admin/media/quarantine/{mediaId}", AdminOperation::media_quarantine),
        route("POST", "/_merovingian/admin/media/release/{mediaId}", AdminOperation::media_release),
        route("POST", "/_merovingian/admin/media/remove/{mediaId}", AdminOperation::media_remove),
        route("GET", "/_merovingian/admin/registration_tokens", AdminOperation::registration_token_list),
        route("POST", "/_merovingian/admin/registration_tokens", AdminOperation::registration_token_mint),
        route("DELETE", "/_merovingian/admin/registration_tokens/{tokenId}", AdminOperation::registration_token_revoke),
        route("POST", "/_merovingian/admin/mfa", AdminOperation::mfa_step_up),
    };
    return routes;
}

namespace
{

    // True when `path` has the segments of `path_template`, a `{name}` segment standing for exactly one
    // non-empty segment. Linear in the path, with no allocation.
    [[nodiscard]] auto path_fits_template(std::string_view path_template, std::string_view path) noexcept -> bool
    {
        while (true)
        {
            auto const template_end = path_template.find('/');
            auto const path_end = path.find('/');
            auto const template_segment = path_template.substr(0U, template_end);
            auto const path_segment = path.substr(0U, path_end);
            auto const is_variable =
                template_segment.size() > 2U && template_segment.front() == '{' && template_segment.back() == '}';
            if (is_variable ? path_segment.empty() : template_segment != path_segment)
            {
                return false;
            }
            if (template_end == std::string_view::npos || path_end == std::string_view::npos)
            {
                return template_end == path_end;
            }
            path_template.remove_prefix(template_end + 1U);
            path.remove_prefix(path_end + 1U);
        }
    }

    [[nodiscard]] auto match_admin_target(std::optional<std::string_view> method, std::string_view target)
        -> AdminRouteMatch
    {
        auto const path = target.substr(0U, target.find('?'));
        for (auto const& candidate : admin_routes())
        {
            if (method.has_value() && candidate.method != *method)
            {
                continue;
            }
            if (path_fits_template(candidate.path_template, path))
            {
                return {true, candidate, {}};
            }
        }
        return {false, {}, "admin route not found"};
    }

} // namespace

auto match_admin_route(std::string_view method, std::string_view target) -> AdminRouteMatch
{
    return match_admin_target(method, target);
}

auto match_admin_path(std::string_view target) -> AdminRouteMatch
{
    return match_admin_target(std::nullopt, target);
}

auto make_audit_event(AuditCategory category, std::string_view event_type, std::string_view actor,
                      std::string_view target, std::string_view reason_code, std::string_view request_id)
    -> AuditLogEvent
{
    return {category,
            std::string{event_type},
            std::string{actor},
            sanitized_audit_target(target),
            std::string{reason_code},
            std::string{request_id}};
}

auto audit_log_insert_statement(AuditLogEvent const& event) -> database::PreparedStatement
{
    return {
        "observability_append_audit_event",
        "INSERT INTO audit_log (category, event_type, actor, target, reason_code, request_id) VALUES ($1, $2, $3, $4, "
        "$5, $6)",
        {
          public_value(audit_category_name(event.category)),
          public_value(event.event_type),
          public_value(event.actor),
          public_value(sanitized_audit_target(event.target)),
          public_value(event.reason_code),
          public_value(event.request_id),
          },
    };
}

auto audit_event_summary(AuditLogEvent const& event) -> std::string
{
    return "audit category=" + std::string{audit_category_name(event.category)} + " type=" + event.event_type +
           " actor=" + event.actor + " target=" + sanitized_audit_target(event.target) + " reason=" + event.reason_code;
}

auto log_field_is_sensitive(std::string_view key) -> bool
{
    return contains_sensitive_marker(key);
}

auto sanitized_audit_target(std::string_view target) -> std::string
{
    // Never keep even a prefix of an unknown query value. Limit the delimiter
    // search as well as the output work: a delimiter beyond the output cap
    // cannot affect the retained path.
    auto const query_start = target.substr(0U, observability::max_audit_field_bytes).find('?');
    return observability::bounded_utf8(target.substr(0U, query_start), observability::max_audit_field_bytes);
}

auto sanitized_http_target(std::string_view target) -> std::string
{
    auto const query_start = target.find('?');
    if (query_start == std::string_view::npos)
    {
        return std::string{target};
    }
    auto sanitized = std::string{target.substr(0U, query_start)};
    // The OAuth 2.0 pages and endpoints carry a state, a code, a login hint or a session identifier in their query,
    // under names no marker list can be trusted to cover; their query is never logged, not even redacted (ADR-0786).
    if (query_is_withheld_from_logs(sanitized))
    {
        return sanitized;
    }
    sanitized.push_back('?');
    sanitized.append(sanitize_query(target.substr(query_start + 1U)));
    return sanitized;
}

auto redact_log_value(StructuredLogField const& field) -> std::string
{
    return field.sensitive || log_field_is_sensitive(field.key) ? "<redacted>" : field.value;
}

auto escape_log_controls(std::string_view text) -> std::string
{
    constexpr auto hex_digits = std::string_view{"0123456789abcdef"};
    auto const append_hex = [&hex_digits](std::string& output, unsigned char byte) {
        output.push_back(hex_digits[byte >> 4U]);
        output.push_back(hex_digits[byte & 0x0fU]);
    };

    auto escaped = std::string{};
    escaped.reserve(text.size());
    for (auto index = std::size_t{0U}; index < text.size(); ++index)
    {
        auto const byte = static_cast<unsigned char>(text[index]);
        if (byte == '\n')
        {
            escaped.append("\\n");
        }
        else if (byte == '\r')
        {
            escaped.append("\\r");
        }
        else if (byte == '\t')
        {
            escaped.append("\\t");
        }
        else if (byte < 0x20U || byte == 0x7fU)
        {
            escaped.append("\\x");
            append_hex(escaped, byte);
        }
        else if (auto const next = static_cast<unsigned char>(index + 1U < text.size() ? text[index + 1U] : '\0');
                 byte == 0xc2U && next >= 0x80U && next <= 0x9fU)
        {
            // U+0080-U+009F is encoded as 0xC2 0x80-0x9F. U+009B is a
            // single-character CSI that some terminals act on.
            escaped.append("\\u00");
            append_hex(escaped, next);
            ++index;
        }
        else
        {
            escaped.push_back(text[index]);
        }
    }
    return escaped;
}

namespace
{

    // The number of bytes of `text`, starting at `index`, that `escape_log_controls`
    // treats as one unit: a whole UTF-8 sequence, or a single byte for ASCII and
    // for bytes that are not valid UTF-8. U+0080-U+009F is one two-byte unit, so
    // the C1 escape is never split.
    [[nodiscard]] auto log_unit_length(std::string_view text, std::size_t index) -> std::size_t
    {
        auto const lead = static_cast<unsigned char>(text[index]);
        auto length = std::size_t{1U};
        if (lead >= 0xf0U && lead <= 0xf4U)
        {
            length = 4U;
        }
        else if (lead >= 0xe0U && lead <= 0xefU)
        {
            length = 3U;
        }
        else if (lead >= 0xc2U && lead <= 0xdfU)
        {
            length = 2U;
        }
        if (index + length > text.size())
        {
            return 1U;
        }
        for (auto offset = std::size_t{1U}; offset < length; ++offset)
        {
            if ((static_cast<unsigned char>(text[index + offset]) & 0xc0U) != 0x80U)
            {
                return 1U;
            }
        }
        return length;
    }

} // namespace

// AUTH-9: the width of a unit is the length of what `escape_log_controls`
// emits for it, taken from that function itself so the two cannot drift apart.
auto cap_log_field_value(std::string_view value) -> std::string
{
    auto kept = std::size_t{0U};
    auto escaped_width = std::size_t{0U};
    while (kept < value.size())
    {
        auto const length = log_unit_length(value, kept);
        auto const width = escape_log_controls(value.substr(kept, length)).size();
        if (escaped_width + width > max_log_field_value_bytes)
        {
            break;
        }
        escaped_width += width;
        kept += length;
    }

    if (kept == value.size())
    {
        return std::string{value};
    }

    auto capped = std::string{value.substr(0U, kept)};
    capped.append("...[truncated ");
    capped.append(std::to_string(value.size() - kept));
    capped.append(" bytes]");
    return capped;
}

auto render_log_field_value(StructuredLogField const& field) -> std::string
{
    return cap_log_field_value(redact_log_value(field));
}

// M-11: applies the same sensitivity rule as `log_field_is_sensitive` to a
// freeform message, so the legacy LOG_*/LOGF_* macros (which build a plain
// std::string rather than a std::vector<StructuredLogField>) cannot bypass
// redaction. Scans whitespace-delimited "key=value" tokens; a token whose
// key matches a sensitive marker is rewritten to "key=<redacted>", every
// other token (including plain words with no '=') passes through unchanged.
// Every whitespace character delimits a token and is copied through, so the
// '\n' that ends a composed log line survives a sensitive last token instead
// of being swallowed with its value and joining the next record to this one.
auto redact_log_message(std::string_view message) -> std::string
{
    auto output = std::string{};
    output.reserve(message.size());

    auto pos = std::size_t{0U};
    while (pos < message.size())
    {
        auto const space = message.find_first_of(" \t\r\n", pos);
        auto const token_end = space == std::string_view::npos ? message.size() : space;
        auto const token = message.substr(pos, token_end - pos);

        if (auto const equals = token.find('='); equals != std::string_view::npos && equals > 0U)
        {
            auto const key = token.substr(0U, equals);
            if (log_field_is_sensitive(key))
            {
                output.append(key);
                output.append("=<redacted>");
            }
            else
            {
                output.append(token);
            }
        }
        else
        {
            output.append(token);
        }

        if (space == std::string_view::npos)
        {
            break;
        }
        output.push_back(message[space]);
        pos = space + 1U;
    }

    return output;
}

auto structured_log_summary(StructuredLogEvent const& event) -> std::string
{
    auto summary = event.level + " " + event.logger;
    for (auto const& field : event.fields)
    {
        summary += " " + field.key + "=" + render_log_field_value(field);
    }
    return summary;
}

auto diagnostic_log_summary(std::string_view logger, std::string_view event, std::vector<StructuredLogField> fields)
    -> std::string
{
    fields.insert(fields.begin(), {"event", std::string{event}, false});
    return structured_log_summary({std::string{logger}, "debug", std::move(fields)});
}

auto make_correlation_context(std::uint64_t sequence) -> CorrelationContext
{
    auto const request = hex_encode(sequence, 16U);
    auto const trace = hex_encode(sequence, 16U) + hex_encode(sequence ^ 0x9e3779b97f4a7c15ULL, 16U);
    auto const span = hex_encode(sequence ^ 0xa5a5a5a5a5a5a5a5ULL, 16U);
    return {
        "req-" + request,
        std::move(trace),
        std::move(span),
    };
}

auto current_correlation_context() noexcept -> CorrelationContext const*
{
    auto const& slot = detail::correlation_slot();
    return slot.has_value() ? &*slot : nullptr;
}

auto with_correlation_fields(CorrelationContext const& context, std::vector<StructuredLogField> fields)
    -> std::vector<StructuredLogField>
{
    fields.insert(fields.begin(), {
                                      {"span_id",    context.span_id,    false},
                                      {"trace_id",   context.trace_id,   false},
                                      {"request_id", context.request_id, false},
    });
    return fields;
}

auto logging_boundary_notes() -> std::vector<std::string>
{
    return {
        "Structured logs include request identifiers, trace identifiers, span identifiers, actor identifiers, route "
        "names, and result codes.",
        "Structured logs must not include access tokens, refresh tokens, device keys, signing keys, event content, "
        "media bytes, request bodies, signatures, authorization headers, or plaintext passwords.",
        "Sensitive structured fields are rendered as <redacted> before they leave the logging boundary.",
    };
}

auto metrics_are_safe(std::vector<MetricSample> const& metrics) noexcept -> bool
{
    return std::ranges::all_of(metrics, [](MetricSample const& metric) {
        if (!metric.secret_safe || !metric_name_is_safe(metric.name))
        {
            return false;
        }
        return std::ranges::all_of(metric.labels, [](MetricLabel const& label) {
            return label.secret_safe && label_name_is_safe(label.key);
        });
    });
}

auto prometheus_metrics_summary(std::vector<MetricSample> const& metrics) -> std::string
{
    auto output = std::string{};
    auto documented = std::vector<std::string>{};
    for (auto const& metric : metrics)
    {
        if (!metric.secret_safe || !metric_name_is_safe(metric.name))
        {
            continue;
        }

        if (!std::ranges::any_of(documented, [&metric](std::string const& name) {
                return name == metric.name;
            }))
        {
            documented.push_back(metric.name);
            if (!metric.help.empty())
            {
                output += "# HELP " + metric.name + ' ' + escape_prometheus(metric.help) + '\n';
            }
            output += "# TYPE " + metric.name + ' ' + std::string{metric_type_name(metric.type)} + '\n';
        }

        output += metric.name;
        auto first_label = true;
        for (auto const& label : metric.labels)
        {
            if (!label.secret_safe || !label_name_is_safe(label.key))
            {
                continue;
            }
            output += first_label ? "{" : ",";
            first_label = false;
            output += label.key + "=\"" + escape_prometheus(label.value) + "\"";
        }
        if (!first_label)
        {
            output.push_back('}');
        }
        output += ' ';
        output += std::to_string(metric.value);
        output.push_back('\n');
    }
    return output;
}

auto health_snapshot_summary(HealthCheckSnapshot const& snapshot) -> std::string
{
    auto summary = "health status=" + std::string{health_status_name(snapshot.status)};
    for (auto const& component : snapshot.components)
    {
        summary += " component=" + component.name + ':' + health_status_name(component.status);
    }
    return summary;
}

auto hardening_observability_summary(platform::HardeningSelfCheck const& check) -> std::vector<std::string>
{
    auto summaries = std::vector<std::string>{};
    summaries.reserve(check.checks().size());
    for (auto const& item : check.checks())
    {
        summaries.push_back("hardening " + item.name + '=' + platform::hardening_status_name(item.status));
    }
    return summaries;
}

auto make_observability_snapshot(HealthCheckSnapshot health, std::vector<MetricSample> metrics,
                                 platform::HardeningSelfCheck const& hardening) -> ObservabilitySnapshot
{
    auto status = health.status;
    for (auto const& component : health.components)
    {
        status = worst_status(status, component.status);
    }
    health.status = status;
    return {std::move(health), std::move(metrics), hardening_observability_summary(hardening)};
}

auto observability_snapshot_is_safe(ObservabilitySnapshot const& snapshot) noexcept -> bool
{
    return metrics_are_safe(snapshot.metrics) &&
           std::ranges::all_of(snapshot.hardening_summaries, [](std::string const& summary) {
               return !summary.empty();
           });
}

} // namespace merovingian::observability
