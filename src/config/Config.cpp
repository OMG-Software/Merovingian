// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/config/Config.hpp"

#include "merovingian/auth/Identity.hpp"
#include "merovingian/config/AdminListenerConfig.hpp"
#include "merovingian/config/AppserviceConfig.hpp"
#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/ConfigParser.hpp"
#include "merovingian/config/ConfigValidationFinding.hpp"
#include "merovingian/config/DatabaseBackend.hpp"
#include "merovingian/config/DatabaseConfig.hpp"
#include "merovingian/config/DatabaseRole.hpp"
#include "merovingian/config/DurationParseResult.hpp"
#include "merovingian/config/FederationWorkerConfig.hpp"
#include "merovingian/config/ListenerConfig.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/PasswordHashingConfig.hpp"
#include "merovingian/config/PresenceConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/config/SizeLimitParseResult.hpp"
#include "merovingian/config/SpecialUseIpRanges.hpp"
#include "merovingian/core/Error.hpp"
#include "merovingian/crypto/LiveKitToken.hpp"
#include "merovingian/email/MailboxAddress.hpp"
#include "merovingian/email/SmtpEndpoint.hpp"
#include "merovingian/http/KeepAlive.hpp"
#include "merovingian/http/RateLimit.hpp"
#include "merovingian/net/LoopbackLiteral.hpp"
#include "merovingian/oauth/HandOffAllowlist.hpp"
#include "merovingian/oauth/OAuthBaseUrl.hpp"
#include "merovingian/oauth/ParsedUri.hpp"
#include "merovingian/observability/AdminControlSurface.hpp"
#include "merovingian/observability/AdminSurface.hpp"
#include "merovingian/observability/Observability.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <utility>
#include <variant>
#include <vector>

namespace merovingian::config
{

namespace
{

    auto validate_listener_tls_files(std::vector<ConfigValidationFinding>& findings, ListenerConfig const& listener,
                                     std::string_view prefix) -> void
    {
        if (!listener.tls)
        {
            return;
        }

        if (listener.tls_certificate_file.empty())
        {
            findings.push_back(
                {std::string{prefix} + ".tls_certificate_file", "TLS listener requires a certificate file"});
        }
        if (listener.tls_private_key_file.empty())
        {
            findings.push_back(
                {std::string{prefix} + ".tls_private_key_file", "TLS listener requires a private key file"});
        }
    }

    // A bind's host (brackets removed) and port, split at the last ':'. The port is 0 when it does not read.
    struct BindParts final
    {
        std::string_view host;
        std::uint32_t port = 0U;
    };

    [[nodiscard]] auto split_bind(std::string_view bind) noexcept -> BindParts
    {
        auto const separator = bind.rfind(':');
        if (separator == std::string_view::npos)
        {
            return {};
        }
        auto host = bind.substr(0U, separator);
        if (host.size() >= 2U && host.front() == '[' && host.back() == ']')
        {
            host = host.substr(1U, host.size() - 2U);
        }
        return {host, parse_port(bind.substr(separator + 1U))};
    }

    // An IP literal as the socket layer reads it. An IPv4-mapped IPv6 address is read as the IPv4 address it maps.
    struct BindAddress final
    {
        bool ipv6 = false;
        bool unspecified = false;
        std::array<unsigned char, 16U> bytes{};
    };

    [[nodiscard]] auto read_bind_address(std::string_view host) -> std::optional<BindAddress>
    {
        auto const text = std::string{host};
        auto address = BindAddress{};
        if (::inet_pton(AF_INET, text.c_str(), address.bytes.data()) == 1)
        {
            address.unspecified = std::ranges::all_of(address.bytes, [](unsigned char byte) { return byte == 0U; });
            return address;
        }
        if (::inet_pton(AF_INET6, text.c_str(), address.bytes.data()) != 1)
        {
            return std::nullopt;
        }
        constexpr auto mapped_prefix =
            std::array<unsigned char, 12U>{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0xffU, 0xffU};
        if (std::ranges::equal(std::span{address.bytes}.first(12U), mapped_prefix))
        {
            auto mapped = BindAddress{};
            std::ranges::copy(std::span{address.bytes}.subspan(12U), mapped.bytes.begin());
            mapped.unspecified = std::ranges::all_of(mapped.bytes, [](unsigned char byte) { return byte == 0U; });
            return mapped;
        }
        address.ipv6 = true;
        address.unspecified = std::ranges::all_of(address.bytes, [](unsigned char byte) { return byte == 0U; });
        return address;
    }

    // G3 (ADR-0887): whether the admin listener's bind (a validated IP literal and port) needs the socket another
    // listener's bind takes. Judged on parsed addresses, never on the text, and on the safe side: a host name may
    // resolve to the admin address, `::` takes IPv4 too on a dual-stack system, and `0.0.0.0` takes every IPv4
    // address. An `other` whose port does not read is judged by that listener's own validation.
    [[nodiscard]] auto same_socket_as(std::string_view admin_bind, std::string_view other_bind) -> bool
    {
        auto const admin = split_bind(admin_bind);
        auto const other = split_bind(other_bind);
        if (other.port == 0U || other.port != admin.port)
        {
            return false;
        }
        auto const admin_address = read_bind_address(admin.host);
        auto const other_address = read_bind_address(other.host);
        if (!admin_address.has_value() || !other_address.has_value())
        {
            return true;
        }
        if (other_address->unspecified)
        {
            return other_address->ipv6 || !admin_address->ipv6;
        }
        return admin_address->ipv6 == other_address->ipv6 && admin_address->bytes == other_address->bytes;
    }

    // G3 (ADR-0887): the admin listener must be a surface `observability::admin_surface_is_safe` accepts, an IP
    // literal with a port, and never a bind another listener uses. A disabled one is not judged.
    auto validate_admin_listener(std::vector<ConfigValidationFinding>& findings,
                                 ListenersConfig const& listeners) -> void
    {
        auto const& admin = listeners.admin;
        if (!admin.enabled)
        {
            return;
        }
        auto const [host, port] = split_bind(admin.bind);
        auto surface = observability::AdminControlSurface{};
        surface.surface =
            admin.tls ? observability::AdminSurface::private_https : observability::AdminSurface::loopback_http;
        surface.bind_address = std::string{host};
        surface.enabled = true;
        surface.local_only = true;
        surface.requires_admin_token = true;
        surface.tls_required = admin.tls;
        if (port == 0U || host.empty() || !observability::admin_surface_is_safe(surface))
        {
            findings.push_back({"listeners.admin.bind",
                                admin.tls ? "admin listener must bind a loopback or private IP address and a port"
                                          : "a cleartext admin listener must bind 127.0.0.1 or [::1] and a port; "
                                            "any other private address needs listeners.admin.tls=true"});
        }
        else if (same_socket_as(admin.bind, listeners.client.bind) ||
                 same_socket_as(admin.bind, listeners.federation.bind))
        {
            findings.push_back({"listeners.admin.bind", "admin listener must not share a bind with another listener"});
        }
        validate_listener_tls_files(
            findings,
            ListenerConfig{admin.bind, admin.tls, false, admin.tls_certificate_file, admin.tls_private_key_file},
            "listeners.admin");
    }

    // Which LiveKit address a URL names: the SFU clients connect to, or the room service this server calls.
    enum class livekit_url_kind : std::uint8_t
    {
        sfu,
        api,
    };

    // A LiveKit URL as server.rtc.livekit.url or api_url must be (ADR-0829): read with oauth::ParsedUri (printable
    // ASCII, no userinfo, no fragment, at most 2048 bytes), with a host, no query and a path that does not end in `/`.
    // The SFU URL is `wss`. The API URL is `https`, or `http` only to a loopback IP literal
    // (net::is_loopback_ip_literal, shared with the appservice and SMTP checks), so a cleartext request signed under
    // the API secret never leaves the host.
    [[nodiscard]] auto livekit_url_is_valid(std::string const& url, livekit_url_kind const kind) -> bool
    {
        auto const uri = oauth::ParsedUri::read(url);
        auto const* parsed = std::get_if<oauth::ParsedUri>(&uri);
        if (parsed == nullptr || !parsed->has_authority() || parsed->host().empty() || parsed->has_query() ||
            parsed->path().ends_with('/'))
        {
            return false;
        }
        if (kind == livekit_url_kind::sfu)
        {
            return parsed->scheme() == "wss";
        }
        return parsed->scheme() == "https" ||
               (parsed->scheme() == "http" && net::is_loopback_ip_literal(parsed->host()));
    }

} // namespace

Config::Config(ServerConfig server, ListenersConfig listeners, DatabaseConfig database, SecurityConfig security,
               ClientRateLimitsConfig client_rate_limits, LogModulesConfig log_modules,
               FederationWorkerConfig federation_worker, AppserviceConfig appservice, PresenceConfig presence)
    : m_server{std::move(server)}
    , m_listeners{std::move(listeners)}
    , m_database{std::move(database)}
    , m_security{std::move(security)}
    , m_client_rate_limits{std::move(client_rate_limits)}
    , m_log_modules{std::move(log_modules)}
    , m_federation_worker{std::move(federation_worker)}
    , m_appservice{std::move(appservice)}
    , m_presence{presence}
{
}

auto Config::server() const noexcept -> ServerConfig const&
{
    return m_server;
}

auto Config::server() noexcept -> ServerConfig&
{
    return m_server;
}

auto Config::listeners() const noexcept -> ListenersConfig const&
{
    return m_listeners;
}

auto Config::listeners() noexcept -> ListenersConfig&
{
    return m_listeners;
}

auto Config::database() const noexcept -> DatabaseConfig const&
{
    return m_database;
}

auto Config::database() noexcept -> DatabaseConfig&
{
    return m_database;
}

auto Config::security() const noexcept -> SecurityConfig const&
{
    return m_security;
}

auto Config::security() noexcept -> SecurityConfig&
{
    return m_security;
}

auto Config::client_rate_limits() const noexcept -> ClientRateLimitsConfig const&
{
    return m_client_rate_limits;
}

auto Config::client_rate_limits() noexcept -> ClientRateLimitsConfig&
{
    return m_client_rate_limits;
}

auto Config::log_modules() const noexcept -> LogModulesConfig const&
{
    return m_log_modules;
}

auto Config::log_modules() noexcept -> LogModulesConfig&
{
    return m_log_modules;
}

auto Config::federation_worker() const noexcept -> FederationWorkerConfig const&
{
    return m_federation_worker;
}

auto Config::federation_worker() noexcept -> FederationWorkerConfig&
{
    return m_federation_worker;
}

auto Config::appservice() const noexcept -> AppserviceConfig const&
{
    return m_appservice;
}

auto Config::appservice() noexcept -> AppserviceConfig&
{
    return m_appservice;
}

auto Config::presence() const noexcept -> PresenceConfig const&
{
    return m_presence;
}

auto Config::presence() noexcept -> PresenceConfig&
{
    return m_presence;
}

auto is_ascii_digit(char value) noexcept -> bool
{
    return value >= '0' && value <= '9';
}

auto starts_with(std::string_view value, std::string_view prefix) noexcept -> bool
{
    return value.size() >= prefix.size() && value.substr(0U, prefix.size()) == prefix;
}

auto database_backend_name(DatabaseBackend backend) noexcept -> std::string_view
{
    switch (backend)
    {
    case DatabaseBackend::memory:
        return "memory";
    case DatabaseBackend::postgresql:
        return "postgresql";
    case DatabaseBackend::sqlite:
        return "sqlite";
    }
    return "unknown";
}

auto parse_database_backend(std::string_view value) noexcept -> std::optional<DatabaseBackend>
{
    if (value == "postgresql")
    {
        return DatabaseBackend::postgresql;
    }
    if (value == "sqlite")
    {
        return DatabaseBackend::sqlite;
    }
    return std::nullopt;
}

auto database_backend_performance_warning(DatabaseBackend backend) noexcept -> std::string_view
{
    if (backend == DatabaseBackend::sqlite)
    {
        return "SQLite is intended only for small installations and development; PostgreSQL is recommended for "
               "production or high-throughput deployments.";
    }
    return {};
}

auto database_role_name(DatabaseRole role) noexcept -> std::string_view
{
    return role == DatabaseRole::migration ? "migration" : "runtime";
}

auto parse_database_role(std::string_view value) noexcept -> std::optional<DatabaseRole>
{
    if (value == "runtime")
    {
        return DatabaseRole::runtime;
    }
    if (value == "migration")
    {
        return DatabaseRole::migration;
    }
    return std::nullopt;
}

auto parse_port(std::string_view value) noexcept -> std::uint32_t
{
    if (value.empty())
    {
        return 0U;
    }

    auto port = std::uint32_t{0U};
    for (auto const character : value)
    {
        if (!is_ascii_digit(character))
        {
            return 0U;
        }

        auto const digit = static_cast<std::uint32_t>(character - '0');
        if (port > (65535U - digit) / 10U)
        {
            return 0U;
        }
        port = (port * 10U) + digit;
    }

    return port;
}

auto listener_host(std::string_view bind) noexcept -> std::string_view
{
    auto const separator = bind.rfind(':');
    if (separator == std::string_view::npos)
    {
        return {};
    }

    return bind.substr(0U, separator);
}

auto is_loopback_host(std::string_view host) noexcept -> bool
{
    return host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]";
}

auto is_valid_listener_bind(std::string_view bind) noexcept -> bool
{
    auto const separator = bind.rfind(':');
    if (separator == std::string_view::npos || separator == 0U || separator + 1U >= bind.size())
    {
        return false;
    }

    auto const host = bind.substr(0U, separator);
    auto const port = parse_port(bind.substr(separator + 1U));
    return !host.empty() && port > 0U;
}

auto is_public_listener(ListenerConfig const& listener) noexcept -> bool
{
    return !is_loopback_host(listener_host(listener.bind));
}

auto is_safe_cleartext_listener(ListenerConfig const& listener) noexcept -> bool
{
    // Public listeners must terminate TLS. Loopback cleartext is only
    // permitted when the operator explicitly declares a local reverse
    // proxy owns TLS termination.
    return listener.tls || (is_loopback_host(listener_host(listener.bind)) && listener.reverse_proxy);
}

auto is_valid_public_baseurl(std::string_view public_baseurl) noexcept -> bool
{
    constexpr auto https_scheme = std::string_view{"https://"};
    if (!starts_with(public_baseurl, https_scheme))
    {
        return false;
    }

    auto const authority = public_baseurl.substr(https_scheme.size());
    return !authority.empty() && authority.find(' ') == std::string_view::npos;
}

auto is_valid_https_url(std::string_view url) noexcept -> bool
{
    constexpr auto https_scheme = std::string_view{"https://"};
    if (!starts_with(url, https_scheme))
    {
        return false;
    }

    auto const remainder = url.substr(https_scheme.size());
    return !remainder.empty() && remainder.find(' ') == std::string_view::npos;
}

namespace
{

    // The longest server.turn.uris entry and the most entries one list holds.
    constexpr auto max_turn_uri_bytes = std::size_t{512U};
    constexpr auto max_turn_uris = std::size_t{16U};

    // Whether `uri` is a TURN URI of RFC 7065, strictly: `turn:` or `turns:`, a host (a name or IPv4 address of ASCII
    // letters, digits, `.` and `-`, not starting or ending with `.` or `-`, or a valid IPv6 address (checked with
    // inet_pton) in square brackets, of hex digits, `:` and `.`, so no zone identifier), an optional `:port` of 1 to
    // 65535, and an optional `?transport=udp` or `?transport=tcp`. No userinfo, path, fragment or other query.
    auto is_turn_uri(std::string_view uri) -> bool
    {
        auto const rest = starts_with(uri, "turn:")    ? uri.substr(5U)
                          : starts_with(uri, "turns:") ? uri.substr(6U)
                                                       : std::string_view{};
        auto const question = rest.find('?');
        if (question != std::string_view::npos)
        {
            auto const query = rest.substr(question + 1U);
            if (query != "transport=udp" && query != "transport=tcp")
            {
                return false;
            }
        }
        auto const authority = rest.substr(0U, question);
        auto host = std::string_view{};
        auto port = std::optional<std::string_view>{};
        if (!authority.empty() && authority.front() == '[')
        {
            auto const close = authority.find(']');
            if (close == std::string_view::npos)
            {
                return false;
            }
            host = authority.substr(1U, close - 1U);
            auto const after = authority.substr(close + 1U);
            if (!after.empty())
            {
                if (after.front() != ':')
                {
                    return false;
                }
                port = after.substr(1U);
            }
            if (host.empty() || host.size() >= INET6_ADDRSTRLEN || host.find(':') == std::string_view::npos ||
                !std::ranges::all_of(host, [](char c) {
                    return std::isxdigit(static_cast<unsigned char>(c)) != 0 || c == ':' || c == '.';
                }))
            {
                return false;
            }
            // Only hex digits, `:` and `.` get here (so no zone identifier); the system parser then says whether they
            // spell an IPv6 address. The copy is NUL-terminated because the view is not.
            auto literal = std::array<char, INET6_ADDRSTRLEN>{};
            std::ranges::copy(host, literal.begin());
            auto v6 = in6_addr{};
            if (::inet_pton(AF_INET6, literal.data(), &v6) != 1)
            {
                return false;
            }
        }
        else
        {
            auto const colon = authority.find(':');
            host = authority.substr(0U, colon);
            if (colon != std::string_view::npos)
            {
                port = authority.substr(colon + 1U);
            }
            auto const is_host_byte = [](char c) {
                return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' ||
                       c == '-';
            };
            if (host.empty() || !std::ranges::all_of(host, is_host_byte) || host.front() == '.' ||
                host.front() == '-' || host.back() == '.' || host.back() == '-')
            {
                return false;
            }
        }
        if (port.has_value())
        {
            constexpr auto max_port_digits = std::size_t{5U};
            if (port->empty() || port->size() > max_port_digits || !std::ranges::all_of(*port, is_ascii_digit))
            {
                return false;
            }
            auto const value = std::stoul(std::string{*port});
            if (value == 0U || value > 65535U)
            {
                return false;
            }
        }
        return true;
    }

    // The most entries server.push.allowed_gateway_hosts holds (ADR-0889): delivery compares every pusher's host
    // with each of them.
    constexpr auto max_push_gateway_hosts = std::size_t{64U};

    // Whether `host` is a DNS host name written as delivery compares it: lowercase letters, digits and hyphens in
    // dot-separated labels of 1 to 63 bytes that neither start nor end with a hyphen, at most 253 bytes, with no
    // trailing dot, port, scheme, wildcard or bracketed address. The last label starts with a letter, as every
    // top-level domain does (RFC 3696 section 2), so no IPv4 literal in any form a resolver reads ("127.0.0.1",
    // "127.1", "2130706433", "0x7f.0.0.1") is taken for a host name.
    [[nodiscard]] auto is_lowercase_host_name(std::string_view host) noexcept -> bool
    {
        if (host.empty() || host.size() > 253U)
        {
            return false;
        }
        auto label_length = std::size_t{0U};
        auto previous = '.';
        auto last_label_first = '\0';
        for (auto const character : host)
        {
            if (character == '.')
            {
                if (label_length == 0U || previous == '-')
                {
                    return false;
                }
                label_length = 0U;
            }
            else
            {
                auto const letter_or_digit =
                    (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9');
                if (!letter_or_digit && (character != '-' || label_length == 0U))
                {
                    return false;
                }
                if (label_length == 0U)
                {
                    last_label_first = character;
                }
                if (++label_length > 63U)
                {
                    return false;
                }
            }
            previous = character;
        }
        return label_length != 0U && previous != '-' && last_label_first >= 'a' && last_label_first <= 'z';
    }

    // Why `hosts` is not an acceptable server.push.allowed_gateway_hosts list, or nullopt. Refused, never repaired,
    // so the list the operator reads is the list delivery compares with. Fixed text, never the input.
    [[nodiscard]] auto push_gateway_hosts_error(std::vector<std::string> const& hosts)
        -> std::optional<std::string_view>
    {
        if (hosts.size() > max_push_gateway_hosts)
        {
            return "at most 64 push gateway hosts may be listed";
        }
        for (auto index = std::size_t{0U}; index < hosts.size(); ++index)
        {
            if (!is_lowercase_host_name(hosts[index]))
            {
                return "each entry must be a lowercase host name, not an address, with no scheme, port, path, wildcard "
                       "or trailing dot";
            }
            auto const earlier = hosts.begin() + static_cast<std::ptrdiff_t>(index);
            if (std::ranges::find(hosts.begin(), earlier, hosts[index]) != earlier)
            {
                return "a push gateway host is listed twice";
            }
        }
        return std::nullopt;
    }

    // Why `uris` is not an acceptable server.turn.uris list, or nullopt. Fixed text, never the input.
    auto turn_uris_error(std::vector<std::string> const& uris) -> std::optional<std::string_view>
    {
        if (uris.size() > max_turn_uris)
        {
            return "at most 16 TURN URIs may be listed";
        }
        for (auto index = std::size_t{0U}; index < uris.size(); ++index)
        {
            auto const& uri = uris[index];
            if (!is_turn_uri(uri))
            {
                return "each TURN URI must be turn: or turns: and a host, an optional :port and an optional "
                       "?transport=udp or ?transport=tcp";
            }
            if (uri.size() > max_turn_uri_bytes)
            {
                return "a TURN URI may be at most 512 bytes";
            }
            if (!std::ranges::all_of(uri, [](char c) {
                    return static_cast<unsigned char>(c) >= 0x21U && static_cast<unsigned char>(c) <= 0x7EU;
                }))
            {
                return "a TURN URI must be printable ASCII without whitespace";
            }
            auto const earlier = uris.begin() + static_cast<std::ptrdiff_t>(index);
            if (std::ranges::find(uris.begin(), earlier, uri) != earlier)
            {
                return "a TURN URI may be listed only once";
            }
        }
        return std::nullopt;
    }

} // namespace

auto is_valid_federation_policy(std::string_view policy) noexcept -> bool
{
    return policy == "allow" || policy == "deny";
}

auto is_valid_media_acceptance_policy(std::string_view policy) noexcept -> bool
{
    return policy == "allow" || policy == "allow-after-scan" || policy == "quarantine" || policy == "deny";
}

auto is_valid_federation_server_name(std::string_view server_name) noexcept -> bool
{
    if (server_name.empty() || server_name.size() > 255U || server_name.front() == '.' || server_name.back() == '.')
    {
        return false;
    }

    for (auto const character : server_name)
    {
        auto const is_lower = character >= 'a' && character <= 'z';
        auto const is_upper = character >= 'A' && character <= 'Z';
        auto const is_digit = is_ascii_digit(character);
        if (!is_lower && !is_upper && !is_digit && character != '.' && character != '-' && character != ':')
        {
            return false;
        }
    }

    return true;
}

auto parse_size_limit(std::string_view value) noexcept -> SizeLimitParseResult
{
    if (value.empty())
    {
        return {};
    }

    auto index = std::size_t{0U};
    auto magnitude = std::uint64_t{0U};
    while (index < value.size() && is_ascii_digit(value[index]))
    {
        auto const digit = static_cast<std::uint64_t>(value[index] - '0');
        if (magnitude > (std::numeric_limits<std::uint64_t>::max() - digit) / 10U)
        {
            return {};
        }
        magnitude = (magnitude * 10U) + digit;
        ++index;
    }

    if (index == 0U || magnitude == 0U)
    {
        return {};
    }

    constexpr auto kibibyte = std::uint64_t{1024U};
    constexpr auto mebibyte = kibibyte * kibibyte;
    constexpr auto gibibyte = mebibyte * kibibyte;

    auto multiplier = std::uint64_t{1U};
    auto const suffix = value.substr(index);
    if (suffix.empty() || suffix == "B")
    {
        multiplier = 1U;
    }
    else if (suffix == "KiB")
    {
        multiplier = kibibyte;
    }
    else if (suffix == "MiB")
    {
        multiplier = mebibyte;
    }
    else if (suffix == "GiB")
    {
        multiplier = gibibyte;
    }
    else
    {
        return {};
    }

    if (magnitude > std::numeric_limits<std::uint64_t>::max() / multiplier)
    {
        return {};
    }

    return {true, magnitude * multiplier};
}

auto parse_duration_seconds(std::string_view value) noexcept -> DurationParseResult
{
    if (value.empty())
    {
        return {};
    }

    auto index = std::size_t{0U};
    auto magnitude = std::uint32_t{0U};
    while (index < value.size() && is_ascii_digit(value[index]))
    {
        auto const digit = static_cast<std::uint32_t>(value[index] - '0');
        if (magnitude > (std::numeric_limits<std::uint32_t>::max() - digit) / 10U)
        {
            return {};
        }
        magnitude = (magnitude * 10U) + digit;
        ++index;
    }

    if (index == 0U || magnitude == 0U)
    {
        return {};
    }

    auto multiplier = std::uint32_t{1U};
    auto const suffix = value.substr(index);
    if (suffix == "s")
    {
        multiplier = 1U;
    }
    else if (suffix == "m")
    {
        multiplier = 60U;
    }
    else
    {
        return {};
    }

    if (magnitude > std::numeric_limits<std::uint32_t>::max() / multiplier)
    {
        return {};
    }

    return {true, magnitude * multiplier};
}

namespace
{

    // One entry of appservice.allow_cleartext_hosts (ADR-0515): a bare host name (ASCII letters, digits,
    // `-` and `.`, no empty, leading or trailing label separator) or an IP literal without brackets.
    // A scheme, port, path, userinfo, bracket, wildcard or whitespace makes it a finding, because such an
    // entry could never equal the host of a parsed url and would silently allow nothing.
    [[nodiscard]] auto cleartext_host_entry_is_valid(std::string const& entry) noexcept -> bool
    {
        constexpr auto max_host_length = std::size_t{253U};
        if (entry.empty() || entry.size() > max_host_length)
        {
            return false;
        }
        auto v6 = ::in6_addr{};
        if (entry.find(':') != std::string::npos)
        {
            return ::inet_pton(AF_INET6, entry.c_str(), &v6) == 1;
        }
        if (entry.front() == '.' || entry.back() == '.' || entry.front() == '-' ||
            entry.find("..") != std::string::npos)
        {
            return false;
        }
        return std::ranges::all_of(entry, [](char byte) {
            return (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') || (byte >= '0' && byte <= '9') ||
                   byte == '-' || byte == '.';
        });
    }

    // An IPv4 or IPv6 literal, optionally followed by `/` and a decimal prefix no
    // longer than the address. The federation boundary refuses every address
    // when an entry fails this (federation/Security.cpp range_denies), so an
    // entry that would do that is refused here instead (PR #509 review).
    [[nodiscard]] auto ip_range_is_well_formed(std::string_view range) noexcept -> bool
    {
        auto const slash = range.find('/');
        auto const address = range.substr(0U, slash);
        if (address.empty() || address.size() >= INET6_ADDRSTRLEN)
        {
            return false;
        }
        auto literal = std::array<char, INET6_ADDRSTRLEN>{};
        std::ranges::copy(address, literal.begin());
        auto v4 = in_addr{};
        auto v6 = in6_addr{};
        auto const bits = ::inet_pton(AF_INET, literal.data(), &v4) == 1    ? 32U
                          : ::inet_pton(AF_INET6, literal.data(), &v6) == 1 ? 128U
                                                                            : 0U;
        if (bits == 0U)
        {
            return false;
        }
        if (slash == std::string_view::npos)
        {
            return true;
        }
        auto const text = range.substr(slash + 1U);
        auto prefix = 0U;
        auto const parsed = std::from_chars(text.data(), text.data() + text.size(), prefix);
        return !text.empty() && text.front() != '+' && parsed.ec == std::errc{} &&
               parsed.ptr == text.data() + text.size() && prefix <= bits;
    }

} // namespace

namespace
{

    // One special-use IP block, held as numbers. This table is the only place
    // the loopback, RFC 1918 and ULA blocks are written down (ADR-0516): the
    // default deny list, is_private_or_loopback_range() and
    // private_ip_range_is_allowable() all derive from it.
    struct SpecialUseBlock final
    {
        bool ipv6{false};
        // True for the blocks allow_private_ip_ranges may name. Loopback,
        // link-local, CGNAT, multicast, reserved and NAT64 space are
        // deliberately not allowable.
        bool allowable{false};
        std::array<std::uint8_t, 16U> network{};
        unsigned prefix{0U};
    };

    // Order is the order of the default deny list.
    constexpr auto special_use_blocks = std::array<SpecialUseBlock, 6U>{
        SpecialUseBlock{false, false, {127U},                                                           8U  },
        SpecialUseBlock{false, true,  {10U},                                                            8U  },
        SpecialUseBlock{false, true,  {172U, 16U},                                                      12U },
        SpecialUseBlock{false, true,  {192U, 168U},                                                     16U },
        SpecialUseBlock{true,  false, {0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 1U}, 128U},
        SpecialUseBlock{true,  true,  {0xFCU},                                                          7U  },
    };

    struct ParsedCidr final
    {
        bool ipv6{false};
        std::array<std::uint8_t, 16U> bytes{};
        unsigned prefix{0U};
    };

    // Parse "<address>/<digits>" with an explicit prefix no longer than the
    // address family allows. The address is read with inet_pton, so any valid
    // spelling of it parses to the same bytes.
    [[nodiscard]] auto parse_cidr(std::string_view range) noexcept -> std::optional<ParsedCidr>
    {
        auto const slash = range.find('/');
        if (slash == std::string_view::npos)
        {
            return std::nullopt;
        }
        auto const address = range.substr(0U, slash);
        auto const prefix_text = range.substr(slash + 1U);
        if (address.empty() || address.size() >= INET6_ADDRSTRLEN || prefix_text.empty() ||
            !std::ranges::all_of(prefix_text, [](char character) {
                return character >= '0' && character <= '9';
            }))
        {
            return std::nullopt;
        }
        auto prefix = 0U;
        auto const parsed = std::from_chars(prefix_text.data(), prefix_text.data() + prefix_text.size(), prefix);
        if (parsed.ec != std::errc{} || parsed.ptr != prefix_text.data() + prefix_text.size())
        {
            return std::nullopt;
        }

        auto literal = std::array<char, INET6_ADDRSTRLEN>{};
        std::ranges::copy(address, literal.begin());
        auto result = ParsedCidr{};
        auto v4 = in_addr{};
        auto v6 = in6_addr{};
        if (::inet_pton(AF_INET, literal.data(), &v4) == 1)
        {
            auto const value = ntohl(v4.s_addr);
            for (auto index = 0U; index < 4U; ++index)
            {
                result.bytes[index] = static_cast<std::uint8_t>(value >> (24U - index * 8U));
            }
        }
        else if (::inet_pton(AF_INET6, literal.data(), &v6) == 1)
        {
            result.ipv6 = true;
            std::ranges::copy(v6.s6_addr, result.bytes.begin());
        }
        else
        {
            return std::nullopt;
        }
        if (prefix > (result.ipv6 ? 128U : 32U))
        {
            return std::nullopt;
        }
        result.prefix = prefix;
        return result;
    }

    [[nodiscard]] auto leading_bits_match(std::array<std::uint8_t, 16U> const& address,
                                          std::array<std::uint8_t, 16U> const& network, unsigned bits) noexcept -> bool
    {
        for (auto bit = 0U; bit < bits; ++bit)
        {
            auto const mask = static_cast<std::uint8_t>(0x80U >> (bit % 8U));
            if ((address[bit / 8U] & mask) != (network[bit / 8U] & mask))
            {
                return false;
            }
        }
        return true;
    }

} // namespace

auto default_federation_deny_ip_ranges() -> std::vector<std::string>
{
    auto ranges = std::vector<std::string>{};
    ranges.reserve(special_use_blocks.size());
    for (auto const& block : special_use_blocks)
    {
        auto text = std::array<char, INET6_ADDRSTRLEN>{};
        auto const family = block.ipv6 ? AF_INET6 : AF_INET;
        // Every block in the table is a valid address and the buffer holds the longest one, so this cannot
        // fail. Never skip a block silently: that would drop a range from the default deny list.
        if (::inet_ntop(family, block.network.data(), text.data(), static_cast<socklen_t>(text.size())) == nullptr)
        {
            throw std::logic_error{"special-use IP block cannot be formatted"};
        }
        ranges.push_back(std::string{text.data()} + "/" + std::to_string(block.prefix));
    }
    return ranges;
}

auto is_private_or_loopback_range(std::string_view range) noexcept -> bool
{
    auto const parsed = parse_cidr(range);
    if (!parsed.has_value())
    {
        return false;
    }
    return std::ranges::any_of(special_use_blocks, [&parsed](SpecialUseBlock const& block) {
        return block.ipv6 == parsed->ipv6 && block.prefix == parsed->prefix && block.network == parsed->bytes;
    });
}

auto private_ip_range_is_allowable(std::string_view range) noexcept -> bool
{
    auto const parsed = parse_cidr(range);
    if (!parsed.has_value())
    {
        return false;
    }
    auto const& bytes = parsed->bytes;
    auto const prefix = parsed->prefix;
    auto const bits = parsed->ipv6 ? 128U : 32U;

    // No host bits: "10.0.0.5/8" reads as a host but means a network.
    for (auto bit = prefix; bit < bits; ++bit)
    {
        if ((bytes[bit / 8U] & static_cast<std::uint8_t>(0x80U >> (bit % 8U))) != 0U)
        {
            return false;
        }
    }

    return std::ranges::any_of(special_use_blocks, [&](SpecialUseBlock const& block) {
        return block.allowable && block.ipv6 == parsed->ipv6 && prefix >= block.prefix &&
               leading_bits_match(bytes, block.network, block.prefix);
    });
}

// Parse a "<max>/<window>s" rate-limit value, e.g. "20/60s" or
// "5/60s". Returns std::nullopt on a malformed value. Validates the
// window via the existing `parse_duration_seconds` and the cap against
// the same window/cap constraints `http::rate_limit_policy_is_valid`
// enforces at runtime, so an operator who sets `client_rate_limits.*=0/0s`
// gets rejected at parse time rather than at the first request.
auto parse_rate_limit_policy(std::string_view value) noexcept -> std::optional<http::RateLimitPolicy>
{
    if (value.empty())
    {
        return std::nullopt;
    }
    auto const slash = value.find('/');
    if (slash == std::string_view::npos || slash == 0U || slash + 1U >= value.size())
    {
        return std::nullopt;
    }
    auto const cap_text = value.substr(0U, slash);
    auto const window_text = value.substr(slash + 1U);
    auto cap = std::uint32_t{0U};
    if (!parse_u32_value(cap_text, cap) || cap == 0U)
    {
        return std::nullopt;
    }
    auto const window = parse_duration_seconds(window_text);
    if (!window.valid || window.seconds == 0U || window.seconds > 3600U)
    {
        return std::nullopt;
    }
    return http::RateLimitPolicy{cap, window.seconds};
}

auto parse_log_level(std::string_view value) noexcept -> std::optional<observability::LogLevel>
{
    using observability::LogLevel;
    if (value == "trace")
    {
        return LogLevel::trace;
    }
    if (value == "debug")
    {
        return LogLevel::debug;
    }
    if (value == "info")
    {
        return LogLevel::info;
    }
    if (value == "notice")
    {
        return LogLevel::notice;
    }
    if (value == "warning")
    {
        return LogLevel::warning;
    }
    if (value == "error")
    {
        return LogLevel::error;
    }
    if (value == "critical")
    {
        return LogLevel::critical;
    }
    if (value == "off")
    {
        return LogLevel::off;
    }
    return std::nullopt;
}

auto log_level_name(observability::LogLevel level) noexcept -> std::string_view
{
    using observability::LogLevel;
    switch (level)
    {
    case LogLevel::trace:
        return "trace";
    case LogLevel::debug:
        return "debug";
    case LogLevel::info:
        return "info";
    case LogLevel::notice:
        return "notice";
    case LogLevel::warning:
        return "warning";
    case LogLevel::error:
        return "error";
    case LogLevel::critical:
        return "critical";
    case LogLevel::off:
        return "off";
    }
    return "off";
}

auto validate(Config const& config) -> std::vector<ConfigValidationFinding>
{
    auto findings = std::vector<ConfigValidationFinding>{};

    // Project admission limits, not Matrix protocol maxima or a substitute
    // for checked clock arithmetic. Zero keeps its explicit no-expiry meaning.
    constexpr auto max_access_token_lifetime_ms = std::int64_t{2'592'000'000};   // 30 days
    constexpr auto max_refresh_token_lifetime_ms = std::int64_t{31'536'000'000}; // 365 days
    if (config.security().access_token_lifetime_ms < 0)
    {
        findings.push_back({"security.access_token_lifetime_ms", "must be non-negative; 0 disables expiry"});
    }
    else if (config.security().access_token_lifetime_ms > max_access_token_lifetime_ms)
    {
        findings.push_back({"security.access_token_lifetime_ms", "must not exceed 2592000000 ms (30 days)"});
    }
    if (config.security().refresh_token_lifetime_ms < 0)
    {
        findings.push_back({"security.refresh_token_lifetime_ms", "must be non-negative; 0 disables expiry"});
    }
    else if (config.security().refresh_token_lifetime_ms > max_refresh_token_lifetime_ms)
    {
        findings.push_back({"security.refresh_token_lifetime_ms", "must not exceed 31536000000 ms (365 days)"});
    }

    if (config.security().audit_log_retention_days != 0U &&
        (config.security().audit_log_retention_days < min_audit_log_retention_days ||
         config.security().audit_log_retention_days > max_audit_log_retention_days))
    {
        findings.push_back({"security.audit_log_retention_days", "must be 0 (keep every row) or 30..3650 days"});
    }

    if (config.server().server_name.empty())
    {
        findings.push_back({"server.server_name", "server name must not be empty"});
    }
    // 0.12.5 audit, finding 23: server_name was only checked for emptiness, so
    // malformed values such as ":8000" reached runtime and were used to build
    // user IDs and federation routing keys. Validated against the same grammar
    // the runtime applies to every remote server name (auth::server_name_is_valid,
    // Matrix v1.19 appendices "Server Name"), so a name this server accepts for
    // itself is one its peers will also accept.
    else if (!auth::server_name_is_valid(config.server().server_name))
    {
        findings.push_back({"server.server_name",
                            "server name must match the Matrix v1.19 server_name grammar: a DNS name, IPv4 "
                            "literal, or bracketed IPv6 literal, with an optional :port"});
    }

    // Role separation is all-or-nothing. Configuring only one role is worse
    // than configuring neither: with just a migration role the connection would
    // assume a DDL-capable role and never drop out of it, and with just a
    // runtime role an operator believes migrations are separated when they are
    // not. Fail closed at parse time rather than half-applying either.
    if (config.database().migration_role.empty() != config.database().runtime_role.empty())
    {
        findings.push_back({"database.runtime_role",
                            "database.migration_role and database.runtime_role must be set together or "
                            "both left empty"});
    }

    if (!is_valid_public_baseurl(config.server().public_baseurl))
    {
        findings.push_back({"server.public_baseurl", "public base URL must be a non-empty HTTPS URL"});
    }

    // CORS spec: wildcard origin cannot be combined with credentials. We
    // reject the combination at parse time so an operator never deploys a
    // config that would silently fail browser preflight checks.
    if (config.server().cors.allow_credentials)
    {
        for (auto const& origin : config.server().cors.allowed_origins)
        {
            if (origin == "*")
            {
                findings.push_back({"server.cors.allowed_origins",
                                    "wildcard '*' is incompatible with server.cors.allow_credentials=true "
                                    "(CORS spec violation; list explicit origins instead)"});
                break;
            }
        }
    }

    // Operational work budgets stay finite even when an operator tunes them.
    auto const validate_count = [&findings](std::string_view key, std::uint64_t value, std::uint64_t maximum) {
        if (value == 0U || value > maximum)
        {
            findings.push_back({std::string{key}, "must be between 1 and " + std::to_string(maximum)});
        }
    };
    auto const validate_bytes = [&findings](std::string_view key, std::string_view value, std::uint64_t maximum) {
        auto const parsed = parse_size_limit(value);
        if (!parsed.valid || parsed.bytes == 0U || parsed.bytes > maximum)
        {
            findings.push_back(
                {std::string{key}, "must be a positive byte size no greater than " + std::to_string(maximum)});
        }
    };
    // What one user may store (ADR-0931). Below 1 MiB, the default size of one request, ordinary clients would fail.
    auto const validate_byte_total = [&findings](std::string_view key, std::uint64_t value, std::uint64_t maximum) {
        constexpr auto minimum = std::uint64_t{1048576U};
        if (value < minimum || value > maximum)
        {
            findings.push_back({std::string{key}, "must be between " + std::to_string(minimum) + " and " +
                                                      std::to_string(maximum) + " bytes"});
        }
    };
    validate_count("server.delayed_events.max_scheduled_per_user",
                   config.server().delayed_events.max_scheduled_per_user, max_delayed_events_per_user);
    validate_count("server.delayed_events.max_finalised_per_user",
                   config.server().delayed_events.max_finalised_per_user, max_delayed_events_per_user);
    if (config.server().delayed_events.max_delay_ms < min_delayed_event_delay_ms ||
        config.server().delayed_events.max_delay_ms > max_delayed_event_delay_ms)
    {
        findings.push_back({"server.delayed_events.max_delay_ms",
                            "must be between " + std::to_string(min_delayed_event_delay_ms) + " and " +
                                std::to_string(max_delayed_event_delay_ms) + " milliseconds"});
    }
    validate_count("server.sticky_events.max_per_sender", config.server().sticky_events.max_per_sender,
                   max_sticky_events_per_sender);
    validate_count("server.sticky_events.max_per_room", config.server().sticky_events.max_per_room,
                   max_sticky_events_per_room);
    validate_count("server.client_api.max_sync_rooms", config.server().client_api.max_sync_rooms, 10000U);
    validate_count("server.client_api.max_sync_events_per_room", config.server().client_api.max_sync_events_per_room,
                   1000U);
    validate_count("server.client_api.max_search_events_scanned", config.server().client_api.max_search_events_scanned,
                   1000000U);
    validate_count("server.client_api.max_messages_events_examined",
                   config.server().client_api.max_messages_events_examined, 1000000U);
    validate_count("server.client_api.max_messages_page_size", config.server().client_api.max_messages_page_size,
                   1000U);
    validate_count("server.client_api.max_context_events", config.server().client_api.max_context_events, 1000U);
    validate_count("server.client_api.max_search_page_size", config.server().client_api.max_search_page_size, 1000U);
    validate_count("server.client_api.max_search_context_events", config.server().client_api.max_search_context_events,
                   1000U);
    validate_count("server.client_api.sliding_sync_max_timeline_limit",
                   config.server().client_api.sliding_sync_max_timeline_limit, 1000U);
    validate_count("server.client_api.sliding_sync_max_room_subscriptions",
                   config.server().client_api.sliding_sync_max_room_subscriptions, 4096U);
    validate_count("server.client_api.sliding_sync_max_required_state_entries",
                   config.server().client_api.sliding_sync_max_required_state_entries, 4096U);
    validate_count("server.client_api.sliding_sync_connections_per_device",
                   config.server().client_api.sliding_sync_connections_per_device, 64U);
    validate_count("server.http.sync_threads", config.server().http.sync_threads, 512U);
    validate_count("server.http.sync_max_in_flight", config.server().http.sync_max_in_flight, 16384U);
    validate_count("server.http.sync_max_per_user", config.server().http.sync_max_per_user, 64U);
    validate_count("server.http.sync_max_per_device", config.server().http.sync_max_per_device, 16U);
    validate_count("server.http.media_fetch_threads", config.server().http.media_fetch_threads, 256U);
    validate_count("server.http.media_fetch_max_in_flight", config.server().http.media_fetch_max_in_flight, 1024U);
    validate_count("server.http.media_fetch_max_per_client", config.server().http.media_fetch_max_per_client, 256U);
    validate_count("server.http.client_outbound_max_per_client", config.server().http.client_outbound_max_per_client,
                   128U);
    validate_count("server.http.max_start_line_bytes", config.server().http.max_start_line_bytes, 8192U);
    validate_count("server.http.max_header_bytes", config.server().http.max_header_bytes, 65536U);
    validate_count("server.http.max_header_count", config.server().http.max_header_count, 200U);
    validate_count("security.federation.backfill.max_missing_events",
                   config.security().federation.backfill.max_missing_events, 100U);
    validate_count("security.federation.backfill.max_outbound_calls",
                   config.security().federation.backfill.max_outbound_calls, 256U);
    validate_count("security.federation.backfill.max_state_ids", config.security().federation.backfill.max_state_ids,
                   262144U);
    validate_count("security.federation.backfill.max_auth_chain_ids",
                   config.security().federation.backfill.max_auth_chain_ids, 262144U);
    validate_count("security.federation.backfill.max_snapshot_events",
                   config.security().federation.backfill.max_snapshot_events, 524288U);
    validate_count("security.federation.backfill.max_snapshot_outbound_calls",
                   config.security().federation.backfill.max_snapshot_outbound_calls, 4096U);
    validate_count("security.federation.accepted_transaction_cache_entries",
                   config.security().federation.accepted_transaction_cache_entries, 1000000U);
    validate_count("security.federation.audit_event_cache_entries",
                   config.security().federation.audit_event_cache_entries, 1000000U);
    validate_count("security.federation.key_resolution_cache_entries",
                   config.security().federation.key_resolution_cache_entries, 1000000U);
    validate_count("security.federation.bad_signature_cache_entries",
                   config.security().federation.bad_signature_cache_entries, 1000000U);
    validate_count("security.federation.pending_join_max_rooms", config.security().federation.pending_join_max_rooms,
                   256U);
    validate_count("security.federation.pending_join_max_pdus", config.security().federation.pending_join_max_pdus,
                   4096U);
    validate_count("server.push.max_pushers_per_delivery", config.server().push.max_pushers_per_delivery, 256U);
    validate_count("server.push.max_in_flight_deliveries", config.server().push.max_in_flight_deliveries, 4096U);
    validate_count("server.push.max_pushers_per_user", config.server().push.max_pushers_per_user, 1000U);
    validate_count("server.push.gateway_failure_threshold", config.server().push.gateway_failure_threshold, 100U);
    validate_count("server.push.gateway_cooldown_seconds", config.server().push.gateway_cooldown_seconds, 86400U);
    validate_bytes("server.client_api.max_body_size", config.server().client_api.max_body_size, 67108864U);
    validate_bytes("server.http.max_body_size", config.server().http.max_body_size, 67108864U);
    validate_bytes("security.federation.backfill.response_max_size",
                   config.security().federation.backfill.response_max_size, 67108864U);
    validate_bytes("security.federation.pending_join_max_size", config.security().federation.pending_join_max_size,
                   16777216U);
    validate_count("security.federation.backfill.max_total_outbound_calls",
                   config.security().federation.backfill.max_total_outbound_calls, 4096U);
    auto const backfill_timeout = parse_duration_seconds(config.security().federation.backfill.timeout);
    if (!backfill_timeout.valid || backfill_timeout.seconds == 0U || backfill_timeout.seconds > 300U)
    {
        findings.push_back({"security.federation.backfill.timeout", "must be between 1s and 300s"});
    }
    // An empty password must never pass, and a minimum no client can meet
    // would close registration by accident (ADR-0236).
    validate_count("security.password_policy.min_length", config.security().password_policy.min_length, 1024U);
    // ADR-0246: zero would refuse every login and registration; past the semaphore's
    // compile-time maximum is unbounded hashing, which ADR-0090 exists to prevent.
    validate_count("security.password_hashing.max_concurrent", config.security().password_hashing.max_concurrent,
                   max_password_hashing_concurrency);
    validate_count("security.login_throttle.max_failures_per_source",
                   config.security().login_throttle.max_failures_per_source, 1000U);
    validate_count("security.login_throttle.max_failures_per_account",
                   config.security().login_throttle.max_failures_per_account, 100000U);
    if (config.security().login_throttle.max_failures_per_account <
        config.security().login_throttle.max_failures_per_source)
    {
        findings.push_back({"security.login_throttle.max_failures_per_account",
                            "must be at least security.login_throttle.max_failures_per_source"});
    }
    auto const login_throttle_window = parse_duration_seconds(config.security().login_throttle.window);
    if (!login_throttle_window.valid || login_throttle_window.seconds == 0U || login_throttle_window.seconds > 86400U)
    {
        findings.push_back({"security.login_throttle.window", "must be between 1s and 1440m"});
    }
    validate_count("server.client_api.max_registration_validation_sessions",
                   config.server().client_api.max_registration_validation_sessions, 65536U);
    validate_count("server.client_api.max_registration_validation_sessions_per_remote",
                   config.server().client_api.max_registration_validation_sessions_per_remote, 256U);
    validate_count("server.client_api.max_uia_sessions", config.server().client_api.max_uia_sessions, 65536U);
    validate_count("server.client_api.max_safety_report_rows", config.server().client_api.max_safety_report_rows,
                   10000U);
    validate_count("security.federation.state_resolution.max_state_groups",
                   config.security().federation.state_resolution.max_state_groups, 4096U);
    validate_count("security.federation.state_resolution.max_state_tips_per_server",
                   config.security().federation.state_resolution.max_state_tips_per_server, 4096U);
    validate_count("security.federation.state_resolution.max_unprivileged_state_tips",
                   config.security().federation.state_resolution.max_unprivileged_state_tips, 4096U);
    validate_count("security.federation.state_resolution.max_events_per_state_group",
                   config.security().federation.state_resolution.max_events_per_state_group, 262144U);
    validate_count("security.federation.state_resolution.max_total_state_events",
                   config.security().federation.state_resolution.max_total_state_events, 1048576U);
    validate_count("security.federation.state_resolution.max_conflicted_state_keys",
                   config.security().federation.state_resolution.max_conflicted_state_keys, 262144U);
    validate_count("security.federation.state_resolution.max_mainline_auth_chain_depth",
                   config.security().federation.state_resolution.max_mainline_auth_chain_depth, 100000U);
    validate_count("security.federation.state_resolution.max_auth_chain_walk_events",
                   config.security().federation.state_resolution.max_auth_chain_walk_events, 524288U);
    validate_count("server.client_api.max_notifications_retained_per_user",
                   config.server().client_api.max_notifications_retained_per_user, 100000U);
    validate_count("server.client_api.max_notifications_page_size",
                   config.server().client_api.max_notifications_page_size, 10000U);
    validate_count("server.client_api.max_to_device_messages_per_user_device",
                   config.server().client_api.max_to_device_messages_per_user_device, 1000000U);
    validate_count("server.client_api.max_to_device_message_bytes",
                   config.server().client_api.max_to_device_message_bytes, 16777216U);
    validate_count("server.client_api.max_to_device_bytes_per_user_device",
                   config.server().client_api.max_to_device_bytes_per_user_device, 1073741824U);
    // A message that cannot fit the recipient's byte budget on its own could never be queued.
    if (config.server().client_api.max_to_device_message_bytes >
        config.server().client_api.max_to_device_bytes_per_user_device)
    {
        findings.push_back({"server.client_api.max_to_device_message_bytes",
                            "must not exceed server.client_api.max_to_device_bytes_per_user_device"});
    }
    validate_count("server.client_api.max_to_device_messages_per_user",
                   config.server().client_api.max_to_device_messages_per_user, 10000000U);
    validate_count("server.client_api.max_to_device_bytes_per_user",
                   config.server().client_api.max_to_device_bytes_per_user, 4294967295U);
    // ADR-0618: a message larger than the user's whole budget could never be queued.
    if (config.server().client_api.max_to_device_message_bytes >
        config.server().client_api.max_to_device_bytes_per_user)
    {
        findings.push_back({"server.client_api.max_to_device_message_bytes",
                            "must not exceed server.client_api.max_to_device_bytes_per_user"});
    }
    validate_count("server.client_api.to_device_message_ttl_seconds",
                   config.server().client_api.to_device_message_ttl_seconds, 31536000U);
    validate_count("server.client_api.max_one_time_keys_per_device",
                   config.server().client_api.max_one_time_keys_per_device, 100000U);
    validate_count("server.client_api.max_fallback_keys_per_device",
                   config.server().client_api.max_fallback_keys_per_device, 1024U);
    validate_count("server.client_api.max_key_signatures_per_user",
                   config.server().client_api.max_key_signatures_per_user, 1000000U);
    validate_count("server.client_api.max_key_backup_sessions_per_user",
                   config.server().client_api.max_key_backup_sessions_per_user, 100000000U);
    validate_count("server.client_api.max_key_backup_versions_per_user",
                   config.server().client_api.max_key_backup_versions_per_user, 10000U);
    validate_byte_total("server.client_api.max_key_backup_bytes_per_user",
                        config.server().client_api.max_key_backup_bytes_per_user, 1073741824U);
    validate_count("server.client_api.max_filters_per_user", config.server().client_api.max_filters_per_user, 100000U);
    validate_count("server.client_api.max_global_account_data_per_user",
                   config.server().client_api.max_global_account_data_per_user, 100000U);
    validate_count("server.client_api.max_room_account_data_per_room",
                   config.server().client_api.max_room_account_data_per_room, 100000U);
    validate_byte_total("server.client_api.max_account_data_bytes_per_user",
                        config.server().client_api.max_account_data_bytes_per_user, 134217728U);
    validate_count("server.client_api.max_push_rules_per_user", config.server().client_api.max_push_rules_per_user,
                   10000U);
    validate_count("server.client_api.max_room_aliases_per_user", config.server().client_api.max_room_aliases_per_user,
                   100000U);
    validate_count("server.client_api.max_room_aliases_per_room", config.server().client_api.max_room_aliases_per_room,
                   100000U);
    validate_count("server.client_api.max_threads_page_size", config.server().client_api.max_threads_page_size, 1000U);
    validate_count("server.client_api.max_relations_page_size", config.server().client_api.max_relations_page_size,
                   1000U);
    validate_count("server.client_api.max_create_room_invites", config.server().client_api.max_create_room_invites,
                   10000U);
    validate_count("server.client_api.max_create_room_initial_state",
                   config.server().client_api.max_create_room_initial_state, 10000U);
    validate_count("server.client_api.max_public_rooms_page_size",
                   config.server().client_api.max_public_rooms_page_size, 10000U);
    validate_count("server.client_api.max_hierarchy_rooms", config.server().client_api.max_hierarchy_rooms, 10000U);
    validate_count("security.federation.outbound_queue_capacity", config.security().federation.outbound_queue_capacity,
                   65536U);
    validate_count("security.federation.outbound_max_retries", config.security().federation.outbound_max_retries, 256U);
    validate_count("security.federation.outbound_delivery_threads",
                   config.security().federation.outbound_delivery_threads, 64U);
    validate_count("appservice.connect_timeout_seconds", config.appservice().connect_timeout_seconds, 120U);
    validate_count("appservice.total_timeout_seconds", config.appservice().total_timeout_seconds, 300U);
    validate_bytes("appservice.response_max_size", config.appservice().response_max_size, 67108864U);
    validate_count("appservice.max_queued_events", config.appservice().max_queued_events, 10000000U);
    if (!std::ranges::all_of(config.appservice().allow_cleartext_hosts, cleartext_host_entry_is_valid))
    {
        findings.push_back({"appservice.allow_cleartext_hosts",
                            "every entry must be a bare host name or IP literal: no scheme, port, path, '@', "
                            "brackets, wildcard or whitespace"});
    }
    if (config.appservice().connect_timeout_seconds > config.appservice().total_timeout_seconds)
    {
        findings.push_back({"appservice.connect_timeout_seconds", "must not exceed total_timeout_seconds"});
    }
    if (config.server().http.sync_threads < 4U)
    {
        findings.push_back({"server.http.sync_threads", "sync pool needs at least 4 threads"});
    }
    if (!http::rate_limit_policy_is_valid(config.security().federation.bad_signature_per_ip_rate))
    {
        findings.push_back({"security.federation.bad_signature_per_ip_rate", "must be a positive bounded rate policy"});
    }

    // HTTP keep-alive transport policy. Range-validate here so bad config is
    // rejected at startup rather than silently closing every connection at
    // request time (http::keep_alive_policy_is_valid is fail-closed, but the
    // operator should hear about the bad value, not just see connections die).
    auto const& http_transport = config.server().http;
    if (!http::keep_alive_policy_is_valid({http_transport.keep_alive, http_transport.keep_alive_idle_seconds,
                                           http_transport.keep_alive_max_connections}))
    {
        if (http_transport.keep_alive_idle_seconds == 0U || http_transport.keep_alive_idle_seconds > 300U)
        {
            findings.push_back(
                {"server.http.keep_alive_idle_seconds", "keep-alive idle window must be 1..300 seconds"});
        }
        if (http_transport.keep_alive_max_connections == 0U || http_transport.keep_alive_max_connections > 4096U)
        {
            findings.push_back(
                {"server.http.keep_alive_max_connections", "keep-alive parked-connection cap must be 1..4096"});
        }
    }
    // Per-client connection limits (ADR-0072). The parser already rejects
    // out-of-range text; this catches a Config built in code.
    if (http_transport.max_connections_per_ip == 0U || http_transport.max_connections_per_ip > 65535U)
    {
        findings.push_back({"server.http.max_connections_per_ip", "per-IP connection cap must be 1..65535"});
    }
    // Main request pool size (HTTP-1, ADR-0077). Four is the floor at which the
    // per-client worker share (pool / 4) is one; 256 bounds the thread count.
    if (http_transport.request_threads < 4U || http_transport.request_threads > 256U)
    {
        findings.push_back({"server.http.request_threads", "main request pool size must be 4..256 threads"});
    }
    if (http_transport.ipv6_client_prefix_length == 0U || http_transport.ipv6_client_prefix_length > 128U)
    {
        findings.push_back({"server.http.ipv6_client_prefix_length", "IPv6 client prefix length must be 1..128"});
    }

    // TURN configuration: if a server is supplied the operator must also
    // provide credentials so the endpoint can issue usable credentials.
    // A partially populated turn block (e.g. only a username) is rejected
    // because it would advertise a broken relay to clients.
    auto const& turn = config.server().turn;
    // server.turn.uris is the list form of server.turn.server (ADR-0821). Two ways to name the relays would leave it
    // unclear which one clients get, so both together is refused; each entry is refused, never repaired, when it is
    // not a plain turn: or turns: URI.
    if (!turn.server.empty() && !turn.uris.empty())
    {
        findings.push_back({"server.turn.uris", "set either server.turn.server or server.turn.uris, not both"});
    }
    if (auto const uris_error = turn_uris_error(turn.uris); uris_error.has_value())
    {
        findings.push_back({"server.turn.uris", std::string{*uris_error}});
    }
    auto const turn_configured = !turn.server.empty() || !turn.uris.empty();
    if (!turn.shared_secret_file.empty() && (!turn.username.empty() || !turn.password.empty()))
    {
        // Two ways to issue credentials would leave it unclear which one clients get (ADR-0480).
        findings.push_back(
            {"server.turn.shared_secret_file", "set either shared_secret_file or username and password, not both"});
    }
    else if (turn_configured && turn.shared_secret_file.empty())
    {
        if (turn.username.empty())
        {
            findings.push_back({"server.turn.username", "TURN server configured but username is missing"});
        }
        if (turn.password.empty())
        {
            findings.push_back({"server.turn.password", "TURN server configured but password is missing"});
        }
    }
    else if (!turn_configured && (!turn.username.empty() || !turn.password.empty() || !turn.shared_secret_file.empty()))
    {
        findings.push_back({"server.turn.server", "TURN credentials supplied but no server URI is configured"});
    }
    // A shared-secret TURN credential is a stateless HMAC that cannot be revoked, so CASA v2.1.1 requirement 2.2.3
    // caps its lifetime at 24 hours (docs/casa-requirements.md). The cap holds in every TURN mode and with no TURN
    // server set, so changing the credential mode or adding a server later cannot keep a longer lifetime.
    validate_count("server.turn.ttl_seconds", turn.ttl_seconds, max_turn_credential_ttl_seconds);

    // MatrixRTC transport discovery (ADR-0822): the service URL is sent to every authenticated client and, in the
    // well-known document, to anyone, so it is refused unless it is an absolute https URL with a host. oauth::ParsedUri
    // is the project's strict reader: printable ASCII only, no userinfo, no fragment, at most 2048 bytes. Nothing is
    // repaired, and this server never fetches the URL.
    if (auto const& service_url = config.server().rtc.livekit_service_url; !service_url.empty())
    {
        auto const uri = oauth::ParsedUri::read(service_url);
        auto const* parsed = std::get_if<oauth::ParsedUri>(&uri);
        // Clients append `/sfu/get` or `/get_token` to it, so a query or a trailing slash would build a broken URL.
        if (parsed == nullptr || parsed->scheme() != "https" || !parsed->has_authority() || parsed->host().empty() ||
            parsed->has_query() || parsed->path().ends_with('/'))
        {
            findings.push_back(
                {"server.rtc.livekit.service_url",
                 "must be an https URL with a host, no userinfo, query or fragment, a path that does not "
                 "end in /, no whitespace and at most 2048 bytes"});
        }
    }

    // The built-in MatrixRTC token service (ADR-0829). Its four keys go together, and with the external service URL as
    // well it would be unclear which one clients are sent to, so both are refused. Nothing is repaired.
    auto const& token_service = config.server().rtc.token_service;
    auto const token_service_any_set = !token_service.url.empty() || !token_service.api_url.empty() ||
                                       !token_service.api_key.empty() || !token_service.api_secret_file.empty();
    if (token_service_any_set)
    {
        if (!config.server().rtc.livekit_service_url.empty())
        {
            findings.push_back({"server.rtc.livekit.service_url",
                                "set either service_url or the built-in token service (server.rtc.livekit.url, "
                                "api_url, api_key and api_secret_file), not both"});
        }
        auto const require = [&findings](std::string const& value, std::string_view key) {
            if (value.empty())
            {
                findings.push_back({std::string{key}, "the built-in token service needs server.rtc.livekit.url, "
                                                      "api_url, api_key and api_secret_file together"});
            }
        };
        require(token_service.url, "server.rtc.livekit.url");
        require(token_service.api_url, "server.rtc.livekit.api_url");
        require(token_service.api_key, "server.rtc.livekit.api_key");
        require(token_service.api_secret_file, "server.rtc.livekit.api_secret_file");
        if (!token_service.url.empty() && !livekit_url_is_valid(token_service.url, livekit_url_kind::sfu))
        {
            findings.push_back({"server.rtc.livekit.url",
                                "must be a wss URL with a host, no userinfo, query or fragment, a path that does not "
                                "end in /, no whitespace and at most 2048 bytes"});
        }
        if (!token_service.api_url.empty() && !livekit_url_is_valid(token_service.api_url, livekit_url_kind::api))
        {
            findings.push_back(
                {"server.rtc.livekit.api_url",
                 "must be an https URL, or an http URL to a loopback IP literal, with no userinfo, query "
                 "or fragment, a path that does not end in /, no whitespace and at most 2048 bytes"});
        }
        if (!token_service.api_key.empty() && !crypto::livekit_api_key_is_valid(token_service.api_key))
        {
            findings.push_back({"server.rtc.livekit.api_key", "must be 1 to 128 ASCII letters, digits, _, - and ."});
        }
    }
    if (token_service.token_lifetime_seconds < min_livekit_token_lifetime_seconds ||
        token_service.token_lifetime_seconds > max_livekit_token_lifetime_seconds)
    {
        findings.push_back({"server.rtc.livekit.token_lifetime",
                            "must be between " + std::to_string(min_livekit_token_lifetime_seconds) + "s and " +
                                std::to_string(max_livekit_token_lifetime_seconds) + "s"});
    }

    // The built-in OAuth 2.0 API (ADR-0812, ADR-0816). Every OAuth address is derived from public_baseurl, so with the
    // API on it must be a base URL the OAuth reader accepts (ADR-0773). The other server.oauth.* keys mean nothing
    // with the API off, and are refused rather than silently ignored.
    auto const& oauth_config = config.server().oauth;
    if (oauth_config.enabled)
    {
        if (std::holds_alternative<core::Error>(oauth::OAuthBaseUrl::read(config.server().public_baseurl)))
        {
            findings.push_back({"server.public_baseurl",
                                "with server.oauth.enabled=true, server.public_baseurl must be an https URL with a "
                                "host and no query, fragment or userinfo"});
        }
        // The built-in pages answer the SSO redirect (plan phase 9); an external SSO page beside them would give one
        // redirect endpoint two owners.
        if (!config.server().sso.authorization_url.empty())
        {
            findings.push_back({"server.sso.authorization_url",
                                "server.sso.authorization_url cannot be set while server.oauth.enabled=true"});
        }
    }
    else
    {
        // ADR-0813: with neither API on no user could log in.
        if (!oauth_config.legacy_api_enabled)
        {
            findings.push_back({"server.oauth.legacy_api_enabled",
                                "server.oauth.legacy_api_enabled=false requires server.oauth.enabled=true"});
        }
        if (oauth_config.device_grant_enabled)
        {
            findings.push_back({"server.oauth.device_grant_enabled",
                                "server.oauth.device_grant_enabled=true requires server.oauth.enabled=true"});
        }
        if (!oauth_config.hand_off_redirect_allowlist.empty())
        {
            findings.push_back({"server.oauth.hand_off_redirect_allowlist",
                                "server.oauth.hand_off_redirect_allowlist requires server.oauth.enabled=true"});
        }
    }
    if (auto const error = oauth::hand_off_allowlist_error(oauth_config.hand_off_redirect_allowlist); error.has_value())
    {
        findings.push_back({"server.oauth.hand_off_redirect_allowlist", error->message()});
    }

    // Identity Service API: every trusted server must be an HTTPS URL. An empty trusted list is valid — it means 3PID
    // operations that need an IS fail closed, which is the secure default.
    auto const& identity = config.server().identity_server;
    for (auto const& server_url : identity.trusted_servers)
    {
        if (!is_valid_https_url(server_url))
        {
            findings.push_back(
                {"server.identity_server.trusted_servers", "each trusted identity server must use HTTPS"});
        }
    }
    // An allowed_bind_domains entry is a bare domain compared to the text after an address's last '@'. One that is
    // empty, or holds '@', '*' or whitespace, can never equal one, so every email would be refused with no hint why.
    for (auto const& domain : identity.allowed_bind_domains)
    {
        auto const unmatchable = domain.empty() || domain.find_first_of("@*") != std::string::npos ||
                                 std::ranges::any_of(domain, [](char c) {
                                     return static_cast<unsigned char>(c) <= 0x20U;
                                 });
        if (unmatchable)
        {
            findings.push_back({"server.identity_server.allowed_bind_domains",
                                "each allowed bind domain must be a bare domain such as example.org, with no '@', "
                                "'*' or whitespace"});
        }
    }
    if (identity.total_timeout_seconds < identity.connect_timeout_seconds)
    {
        findings.push_back(
            {"server.identity_server.total_timeout_seconds", "total timeout must be >= connect timeout"});
    }

    // Push Gateway API delivery: same connect/total timeout ordering rule as
    // the identity-server client. Validated regardless of `enabled` so a
    // config that later flips push.enabled=true does not silently inherit an
    // invalid timeout pair.
    auto const& push = config.server().push;
    if (push.total_timeout_seconds < push.connect_timeout_seconds)
    {
        findings.push_back({"server.push.total_timeout_seconds", "total timeout must be >= connect timeout"});
    }
    if (auto const hosts_error = push_gateway_hosts_error(push.allowed_gateway_hosts); hosts_error.has_value())
    {
        findings.push_back({"server.push.allowed_gateway_hosts", std::string{*hosts_error}});
    }

    // Email pushers. The ranges and the timeout ordering are checked whether or not smtp_url is
    // set, so a config that later sets it does not inherit an invalid value. Everything that
    // depends on the relay is checked only when one is configured. No finding quotes a value.
    auto const& email_config = config.server().email;
    if (email_config.connect_timeout_seconds < 1U || email_config.connect_timeout_seconds > 300U)
    {
        findings.push_back({"server.email.connect_timeout_seconds", "expected 1 to 300 seconds"});
    }
    if (email_config.total_timeout_seconds < 1U || email_config.total_timeout_seconds > 600U)
    {
        findings.push_back({"server.email.total_timeout_seconds", "expected 1 to 600 seconds"});
    }
    if (email_config.total_timeout_seconds < email_config.connect_timeout_seconds)
    {
        findings.push_back({"server.email.total_timeout_seconds", "total timeout must be >= connect timeout"});
    }
    if (email_config.notification_delay_seconds > 86400U)
    {
        findings.push_back({"server.email.notification_delay_seconds", "expected at most 86400 seconds"});
    }
    if (email_config.notification_throttle_seconds > 604800U)
    {
        findings.push_back({"server.email.notification_throttle_seconds", "expected at most 604800 seconds"});
    }
    if (!email_config.smtp_url.empty())
    {
        auto const endpoint = merovingian::email::parse_smtp_url(email_config.smtp_url);
        if (!endpoint.has_value())
        {
            findings.push_back({"server.email.smtp_url",
                                "expected smtps://host[:port] or smtp://host[:port] with no userinfo, path or query"});
        }
        if (email_config.from.empty() || !merovingian::email::is_safe_mailbox_address(email_config.from))
        {
            findings.push_back(
                {"server.email.from", "a plain address (local@domain) is required when smtp_url is set"});
        }
        if (email_config.username.empty() != email_config.password_file.empty())
        {
            findings.push_back({"server.email.password_file", "username and password_file must be set together"});
        }
        if (!email_config.username.empty())
        {
            auto const printable = [](char const character) {
                auto const byte = static_cast<unsigned char>(character);
                return byte >= 0x21U && byte <= 0x7EU;
            };
            if (email_config.username.size() > 256U || !std::ranges::all_of(email_config.username, printable))
            {
                findings.push_back(
                    {"server.email.username", "expected printable ASCII with no spaces, at most 256 bytes"});
            }
        }
        if (endpoint.has_value() && !email_config.require_tls)
        {
            if (endpoint->implicit_tls)
            {
                findings.push_back({"server.email.require_tls", "require_tls=false applies only to a smtp:// relay"});
            }
            if (!endpoint->loopback_literal)
            {
                findings.push_back({"server.email.require_tls",
                                    "a cleartext SMTP relay must be a loopback IP literal (127.0.0.0/8 or [::1])"});
            }
            if (!email_config.username.empty())
            {
                findings.push_back(
                    {"server.email.username", "credentials are never sent without TLS; set require_tls=true"});
            }
        }
    }

    // SSO login: when enabled, both the external authorization endpoint and
    // at least one redirectUrl allowlist entry are required -- an enabled
    // flow with an empty allowlist would advertise m.login.sso while every
    // redirect request is rejected, which is confusing rather than secure,
    // so we reject the config outright instead (fail closed at parse time).
    auto const& sso = config.server().sso;
    if (sso.enabled)
    {
        if (sso.authorization_url.empty())
        {
            findings.push_back({"server.sso.authorization_url", "SSO enabled but authorization_url is missing"});
        }
        else if (!is_valid_https_url(sso.authorization_url))
        {
            findings.push_back({"server.sso.authorization_url", "SSO authorization_url must use HTTPS"});
        }
        if (sso.redirect_url_allowlist.empty())
        {
            findings.push_back(
                {"server.sso.redirect_url_allowlist", "SSO enabled but redirect_url_allowlist is empty"});
        }
    }
    for (auto const& allowed : sso.redirect_url_allowlist)
    {
        if (!is_valid_https_url(allowed))
        {
            findings.push_back(
                {"server.sso.redirect_url_allowlist", "each redirectUrl allowlist entry must use HTTPS"});
        }
    }
    auto seen_idp_ids = std::vector<std::string>{};
    for (auto const& idp : sso.identity_providers)
    {
        if (idp.id.empty())
        {
            findings.push_back({"server.sso.identity_providers", "identity provider id must not be empty"});
        }
        else if (std::ranges::find(seen_idp_ids, idp.id) != seen_idp_ids.end())
        {
            findings.push_back({"server.sso.identity_providers", "duplicate identity provider id: " + idp.id});
        }
        else
        {
            seen_idp_ids.push_back(idp.id);
        }
        if (idp.name.empty())
        {
            findings.push_back(
                {"server.sso.identity_providers." + idp.id + ".name", "identity provider name must not be empty"});
        }
        if (!idp.icon.empty() && !idp.icon.starts_with("mxc://"))
        {
            findings.push_back(
                {"server.sso.identity_providers." + idp.id + ".icon", "identity provider icon must be an mxc:// URI"});
        }
    }

    if (!is_valid_listener_bind(config.listeners().client.bind))
    {
        findings.push_back({"listeners.client.bind", "client listener bind address must be host:port"});
    }
    else
    {
        if (!is_safe_cleartext_listener(config.listeners().client))
        {
            if (is_public_listener(config.listeners().client))
            {
                findings.push_back({"listeners.client.tls", "public client listener must use TLS"});
            }
            else
            {
                findings.push_back({"listeners.client.reverse_proxy",
                                    "loopback cleartext client listener must declare reverse_proxy=true"});
            }
        }
        if (is_public_listener(config.listeners().client) && config.listeners().client.reverse_proxy)
        {
            findings.push_back(
                {"listeners.client.reverse_proxy",
                 "public client listener cannot be behind a local reverse proxy; set reverse_proxy=false"});
        }
    }
    validate_listener_tls_files(findings, config.listeners().client, "listeners.client");

    if (!is_valid_listener_bind(config.listeners().federation.bind))
    {
        findings.push_back({"listeners.federation.bind", "federation listener bind address must be host:port"});
    }
    else
    {
        if (!is_safe_cleartext_listener(config.listeners().federation))
        {
            if (is_public_listener(config.listeners().federation))
            {
                findings.push_back({"listeners.federation.tls", "public federation listener must use TLS"});
            }
            else
            {
                findings.push_back({"listeners.federation.reverse_proxy",
                                    "loopback cleartext federation listener must declare reverse_proxy=true"});
            }
        }
        if (is_public_listener(config.listeners().federation) && config.listeners().federation.reverse_proxy)
        {
            findings.push_back(
                {"listeners.federation.reverse_proxy",
                 "public federation listener cannot be behind a local reverse proxy; set reverse_proxy=false"});
        }
    }
    validate_listener_tls_files(findings, config.listeners().federation, "listeners.federation");
    validate_admin_listener(findings, config.listeners());

    if (config.database().backend == DatabaseBackend::postgresql && config.database().uri_file.empty())
    {
        findings.push_back({"database.uri_file", "database URI file must not be empty for PostgreSQL"});
    }

    if (config.database().backend == DatabaseBackend::sqlite && config.database().sqlite_path.empty())
    {
        findings.push_back({"database.sqlite_path", "SQLite database path must not be empty"});
    }

    if (config.database().pool_size == 0U)
    {
        findings.push_back({"database.pool_size", "database pool size must be greater than zero"});
    }

    if (config.federation_worker().shards == 0U)
    {
        findings.push_back({"federation.worker.shards", "federation.worker.shards must be greater than zero"});
    }
    if (config.federation_worker().threads == 0U)
    {
        findings.push_back({"federation.worker.threads", "federation.worker.threads must be greater than zero"});
    }
    if (config.federation_worker().relay_threads == 0U)
    {
        findings.push_back(
            {"federation.worker.relay_threads", "federation.worker.relay_threads must be greater than zero"});
    }
    if (config.federation_worker().request_timeout_seconds == 0U)
    {
        findings.push_back({"federation.worker.request_timeout_seconds",
                            "federation.worker.request_timeout_seconds must be greater than zero"});
    }

    if (config.security().registration.enabled && !config.security().registration.require_token &&
        !config.security().registration.allow_open_registration)
    {
        findings.push_back({"security.registration.require_token",
                            "open registration requires token protection, or an explicit "
                            "security.registration.allow_open_registration=true"});
    }

    if (!config.security().encryption.default_for_new_rooms)
    {
        findings.push_back({"security.encryption.default_for_new_rooms", "new rooms must default to encrypted"});
    }

    if (!config.security().encryption.require_for_direct_messages)
    {
        findings.push_back(
            {"security.encryption.require_for_direct_messages", "direct messages must require encryption"});
    }

    if (!is_valid_federation_policy(config.security().federation.default_policy))
    {
        findings.push_back({"security.federation.default_policy", "federation default policy must be allow or deny"});
    }

    if (!is_valid_media_acceptance_policy(config.security().media.local_upload_policy))
    {
        findings.push_back({"security.media.local_upload_policy",
                            "media acceptance policy must be allow, allow-after-scan, quarantine, or deny"});
    }

    if (!is_valid_media_acceptance_policy(config.security().media.remote_fetch_media_policy))
    {
        findings.push_back({"security.media.remote_fetch_media_policy",
                            "media acceptance policy must be allow, allow-after-scan, quarantine, or deny"});
    }

    if (config.security().federation.enabled && config.security().federation.default_policy == "deny" &&
        config.security().federation.allowed_servers.empty())
    {
        findings.push_back(
            {"security.federation.allowed_servers", "deny-by-default federation requires an allowed server list"});
    }

    for (auto const& allowed_server : config.security().federation.allowed_servers)
    {
        if (!is_valid_federation_server_name(allowed_server))
        {
            findings.push_back({"security.federation.allowed_servers", "allowed federation server name is invalid"});
            break;
        }
    }

    for (auto const& denied_server : config.security().federation.denied_servers)
    {
        if (!is_valid_federation_server_name(denied_server))
        {
            findings.push_back({"security.federation.denied_servers", "denied federation server name is invalid"});
            break;
        }
    }

    if (!config.security().federation.require_valid_tls)
    {
        findings.push_back({"security.federation.require_valid_tls", "federation TLS validation is required"});
    }

    if (!config.security().federation.verify_json_signatures)
    {
        findings.push_back(
            {"security.federation.verify_json_signatures", "federation JSON signatures must be verified"});
    }

    auto has_private_or_loopback_block = false;
    for (auto const& range : config.security().federation.deny_ip_ranges)
    {
        has_private_or_loopback_block = has_private_or_loopback_block || is_private_or_loopback_range(range);
    }

    if (!has_private_or_loopback_block)
    {
        findings.push_back({"security.federation.deny_ip_ranges", "federation must block private or loopback ranges"});
    }
    if (auto const& ranges = config.security().federation.deny_ip_ranges;
        !std::ranges::all_of(ranges, ip_range_is_well_formed))
    {
        findings.push_back({"security.federation.deny_ip_ranges",
                            "every federation deny range must be an IP address or CIDR range such as 10.0.0.0/8 or "
                            "fc00::/7; a malformed entry would deny every address"});
    }
    if (auto const& ranges = config.security().federation.allow_private_ip_ranges;
        !std::ranges::all_of(ranges, private_ip_range_is_allowable))
    {
        findings.push_back({"security.federation.allow_private_ip_ranges",
                            "every allowed private range must be a CIDR network with no host bits set inside "
                            "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or fc00::/7; loopback, link-local and other "
                            "reserved space can never be allowed"});
    }

    validate_count("security.federation.query.max_backfill_pdus", config.security().federation.query.max_backfill_pdus,
                   10000U);
    validate_count("security.federation.query.max_missing_events_pdus",
                   config.security().federation.query.max_missing_events_pdus, 1000U);
    validate_count("security.federation.query.max_missing_events_latest",
                   config.security().federation.query.max_missing_events_latest, 1000U);
    validate_count("security.federation.query.max_missing_events_traversal",
                   config.security().federation.query.max_missing_events_traversal, 100000U);
    auto const federation_max_transaction_size = parse_size_limit(config.security().federation.max_transaction_size);
    if (!federation_max_transaction_size.valid || federation_max_transaction_size.bytes == 0U ||
        federation_max_transaction_size.bytes > 64U * 1024U * 1024U)
    {
        findings.push_back({"security.federation.max_transaction_size",
                            "federation transaction size must be a positive byte size no greater than 64MiB"});
    }
    // The spec allows a transaction of up to 50 PDUs and 100 EDUs (SS API "Transactions"), so a lower limit makes
    // /send refuse a legal transaction. The keys stay, but the only value they take is the spec's own (owner decision
    // 2026-11-07).
    if (config.security().federation.max_transaction_pdus != 50U)
    {
        findings.push_back({"security.federation.max_transaction_pdus",
                            "federation transaction PDU limit must be 50, the Matrix limit; a lower value would "
                            "refuse legal transactions"});
    }
    if (config.security().federation.max_transaction_edus != 100U)
    {
        findings.push_back({"security.federation.max_transaction_edus",
                            "federation transaction EDU limit must be 100, the Matrix limit; a lower value would "
                            "refuse legal transactions"});
    }
    if (!http::rate_limit_policy_is_valid(config.security().federation.per_origin_transaction_rate))
    {
        findings.push_back({"security.federation.per_origin_transaction_rate",
                            "federation per-origin transaction rate must be N>0 per Ws>0"});
    }
    if (!http::rate_limit_policy_is_valid(config.security().federation.per_origin_pdu_rate))
    {
        findings.push_back(
            {"security.federation.per_origin_pdu_rate", "federation per-origin PDU rate must be N>0 per Ws>0"});
    }
    if (!http::rate_limit_policy_is_valid(config.security().federation.per_origin_edu_rate))
    {
        findings.push_back(
            {"security.federation.per_origin_edu_rate", "federation per-origin EDU rate must be N>0 per Ws>0"});
    }
    if (!http::rate_limit_policy_is_valid(config.security().federation.per_origin_request_rate))
    {
        findings.push_back({"security.federation.per_origin_request_rate",
                            "federation per-origin non-/send request rate must be N>0 per Ws>0"});
    }

    auto const federation_remote_timeout = parse_duration_seconds(config.security().federation.remote_timeout);
    if (!federation_remote_timeout.valid)
    {
        findings.push_back(
            {"security.federation.remote_timeout", "federation remote timeout must be a positive bounded duration"});
    }

    auto const federation_join_timeout = parse_duration_seconds(config.security().federation.join_timeout);
    if (!federation_join_timeout.valid)
    {
        findings.push_back(
            {"security.federation.join_timeout", "federation join timeout must be a positive bounded duration"});
    }

    if (config.security().federation.join_parallelism == 0U)
    {
        findings.push_back(
            {"security.federation.join_parallelism", "federation join parallelism must be a positive integer"});
    }

    // Pre-authentication key-resolution budgets. An invalid policy or a zero
    // in-flight cap must be a startup error, never a silent "no limit" or a
    // cap that rejects every resolution -- both turn a protective control into
    // an outage or an open door depending on which way the code reads it.
    if (!http::rate_limit_policy_is_valid(config.security().federation.key_resolution_per_ip_rate))
    {
        findings.push_back({"security.federation.key_resolution_per_ip_rate",
                            "federation key-resolution per-IP rate must be a positive N/Ns policy"});
    }

    if (config.security().federation.key_resolution_max_in_flight == 0U)
    {
        findings.push_back({"security.federation.key_resolution_max_in_flight",
                            "federation key-resolution in-flight cap must be a positive integer"});
    }

    // "0s" is a legitimate value here (negative caching disabled), so only a
    // malformed duration is a finding.
    if (!parse_duration_seconds(config.security().federation.key_resolution_failure_ttl).valid &&
        config.security().federation.key_resolution_failure_ttl != "0s")
    {
        findings.push_back({"security.federation.key_resolution_failure_ttl",
                            "federation key-resolution failure TTL must be a bounded duration (or 0s to disable)"});
    }

    auto const federation_join_race_deadline = parse_duration_seconds(config.security().federation.join_race_deadline);
    if (!federation_join_race_deadline.valid)
    {
        findings.push_back({"security.federation.join_race_deadline",
                            "federation join race deadline must be a positive bounded duration"});
    }

    if (config.security().federation.join_max_candidates == 0U)
    {
        findings.push_back(
            {"security.federation.join_max_candidates", "federation join max candidates must be a positive integer"});
    }

    if (config.security().federation.join_state_key_parallelism == 0U)
    {
        findings.push_back({"security.federation.join_state_key_parallelism",
                            "federation join state key parallelism must be a positive integer"});
    }

    auto const federation_join_response_max_size =
        parse_size_limit(config.security().federation.join_response_max_size);
    if (!federation_join_response_max_size.valid)
    {
        findings.push_back({"security.federation.join_response_max_size",
                            "federation join response max size must be a positive bounded byte size"});
    }

    // OPS-3: an optional media size limit is empty for "no limit"; anything
    // else must parse, because a value that fails to parse used to mean no limit.
    for (auto const& [field, value] : {
             std::pair{"security.media.max_total_size",              &config.security().media.max_total_size   },
             std::pair{"security.media.max_size_per_user",           &config.security().media.max_size_per_user},
             std::pair{"security.media.remote_media_cache_max_size",
                       &config.security().media.remote_media_cache_max_size                                    },
    })
    {
        if (!value->empty() && !parse_size_limit(*value).valid)
        {
            findings.push_back({field, "media size limit must be empty (no limit) or a positive size such as "
                                       "250GiB; accepted suffixes are B, KiB, MiB and GiB"});
        }
    }
    // The thumbnail cache is a budget, not a limit: empty or `0` disables it
    // (ADR-0152); anything else must parse.
    if (auto const& size = config.security().media.thumbnail_cache_size;
        !size.empty() && size != "0" && !parse_size_limit(size).valid)
    {
        findings.push_back({"security.media.thumbnail_cache_size",
                            "thumbnail cache size must be empty or 0 (disabled) or a positive size such as 64MiB; "
                            "accepted suffixes are B, KiB, MiB and GiB"});
    }
    if (config.security().media.thumbnail_max_concurrent_per_user == 0U ||
        config.security().media.thumbnail_max_concurrent_per_user > 64U)
    {
        findings.push_back({"security.media.thumbnail_max_concurrent_per_user", "must be between 1 and 64"});
    }
    // ADR-0212: asynchronous uploads are bounded per user and server-wide; a
    // zero cap would refuse every create, and an unbounded one is the defect
    // the caps exist to prevent.
    auto const& media = config.security().media;
    if (media.pending_upload_ttl_seconds < 60U || media.pending_upload_ttl_seconds > 604800U)
    {
        findings.push_back({"security.media.pending_upload_ttl_seconds", "must be between 60 and 604800"});
    }
    if (media.max_pending_uploads_per_user == 0U || media.max_pending_uploads_per_user > 1000U)
    {
        findings.push_back({"security.media.max_pending_uploads_per_user", "must be between 1 and 1000"});
    }
    if (media.max_pending_uploads == 0U || media.max_pending_uploads > 1000000U)
    {
        findings.push_back({"security.media.max_pending_uploads", "must be between 1 and 1000000"});
    }
    if (media.pending_upload_max_wait_ms > 60000U)
    {
        findings.push_back({"security.media.pending_upload_max_wait_ms", "must be between 0 and 60000"});
    }
    // G15, ADR-0565: the clamd scanner. The socket path is an absolute filesystem path that fits
    // sockaddr_un::sun_path on every supported platform (104 bytes on the BSDs, NUL included), and
    // scanning needs the scanner switch on: with it off the repository ignores the verdict, so a
    // configured daemon would be a silent no-op.
    if (!media.clamd_socket_path.empty())
    {
        auto const& socket_path = media.clamd_socket_path;
        if (socket_path.front() != '/')
        {
            findings.push_back({"security.media.clamd_socket_path", "must be an absolute path"});
        }
        else if (socket_path.size() > 103U)
        {
            findings.push_back({"security.media.clamd_socket_path", "must be at most 103 bytes"});
        }
        else if (std::ranges::any_of(socket_path, [](char const c) {
                     return static_cast<unsigned char>(c) < 0x20U || static_cast<unsigned char>(c) == 0x7FU;
                 }))
        {
            findings.push_back({"security.media.clamd_socket_path", "must not contain control characters"});
        }
        if (!media.enable_av_scanner)
        {
            findings.push_back({"security.media.clamd_socket_path",
                                "requires security.media.enable_av_scanner=true, or the verdict is ignored"});
        }
    }
    if (media.clamd_timeout_ms < 100U || media.clamd_timeout_ms > 120000U)
    {
        findings.push_back({"security.media.clamd_timeout_ms", "must be between 100 and 120000"});
    }
    if (media.clamd_max_concurrent == 0U || media.clamd_max_concurrent > 64U)
    {
        findings.push_back({"security.media.clamd_max_concurrent", "must be between 1 and 64"});
    }
    if (auto const scan_limit = parse_size_limit(media.clamd_max_scan_size);
        !scan_limit.valid || scan_limit.bytes == 0U || scan_limit.bytes > 1024ULL * 1024ULL * 1024ULL)
    {
        findings.push_back({"security.media.clamd_max_scan_size",
                            "must be a positive size no larger than 1GiB, such as 25MiB (clamd's default "
                            "StreamMaxLength); accepted suffixes are B, KiB, MiB and GiB"});
    }
    // ADR-0213: URL preview fetches are bounded in bytes, time and hops.
    for (auto const& [field, value] : {
             std::pair{"security.media.url_preview_max_page_size",  &media.url_preview_max_page_size },
             std::pair{"security.media.url_preview_max_image_size", &media.url_preview_max_image_size},
    })
    {
        auto const parsed = parse_size_limit(*value);
        if (!parsed.valid || parsed.bytes == 0U || parsed.bytes > 64U * 1024U * 1024U)
        {
            findings.push_back({field, "must be a positive size no larger than 64MiB, such as 1MiB"});
        }
    }
    if (media.url_preview_timeout_seconds == 0U || media.url_preview_timeout_seconds > 30U)
    {
        findings.push_back({"security.media.url_preview_timeout_seconds", "must be between 1 and 30"});
    }
    if (media.url_preview_max_redirects > 5U)
    {
        findings.push_back({"security.media.url_preview_max_redirects", "must be between 0 and 5"});
    }
    if (media.url_preview_cache_ttl_seconds > 86400U)
    {
        findings.push_back({"security.media.url_preview_cache_ttl_seconds", "must be between 0 and 86400"});
    }
    if (media.url_preview_cache_max_entries > 100000U)
    {
        findings.push_back({"security.media.url_preview_cache_max_entries", "must be between 0 and 100000"});
    }
    auto const media_max_upload_size = parse_size_limit(config.security().media.max_upload_size);
    if (!media_max_upload_size.valid)
    {
        findings.push_back(
            {"security.media.max_upload_size", "media upload size must be a positive bounded byte size"});
    }

    if (!config.security().media.block_private_ip_fetches)
    {
        findings.push_back({"security.media.block_private_ip_fetches", "remote media fetches must block private IPs"});
    }

    auto const media_remote_fetch_timeout = parse_duration_seconds(config.security().media.remote_fetch_timeout);
    if (!media_remote_fetch_timeout.valid)
    {
        findings.push_back(
            {"security.media.remote_fetch_timeout", "media remote fetch timeout must be a positive bounded duration"});
    }

    if (!config.security().media.decode_in_sandbox)
    {
        findings.push_back({"security.media.decode_in_sandbox", "media decoding must happen in a sandbox"});
    }

    if (config.security().trust_safety.enabled && config.security().trust_safety.policy_server_url.empty())
    {
        findings.push_back(
            {"security.trust_safety.policy_server_url", "trust-safety transport requires a policy server URL"});
    }

    if (!config.security().trust_safety.policy_server_url.empty() &&
        !starts_with(config.security().trust_safety.policy_server_url, "https://"))
    {
        findings.push_back(
            {"security.trust_safety.policy_server_url", "trust-safety policy server URL must use HTTPS"});
    }

    if (!config.security().trust_safety.policy_server_timeout.empty())
    {
        auto const trust_safety_timeout = parse_duration_seconds(config.security().trust_safety.policy_server_timeout);
        if (!trust_safety_timeout.valid)
        {
            findings.push_back({"security.trust_safety.policy_server_timeout",
                                "trust-safety policy server timeout must be a positive bounded duration"});
        }
    }

    if (!config.security().logging.redact_tokens)
    {
        findings.push_back({"security.logging.redact_tokens", "tokens must be redacted from logs"});
    }

    if (!config.security().logging.redact_event_content)
    {
        findings.push_back({"security.logging.redact_event_content", "event content must be redacted from logs"});
    }

    // Per-endpoint rate-limit policies. The map is operator-supplied, so
    // the validator confirms the structural contract the runtime
    // depends on: every entry's `max_requests` and `window_seconds` are
    // strictly positive. Empty targets are also rejected so an operator
    // typo (a stray blank line) does not silently insert a catch-all
    // entry that shadows the configured `default_per_ip`.
    // The upper bound mirrors http::rate_limit_policy_is_valid() (RateLimit.hpp):
    // a policy Config.cpp accepts but the engine later rejects as invalid resolves
    // to nullopt at runtime, and an unresolvable policy must never be silently
    // treated as "no limit" (see RateLimitEngine::check() fail-closed behaviour).
    constexpr auto max_window_seconds = 3600U;
    for (auto const& [target, policy] : config.client_rate_limits().per_ip)
    {
        if (target.empty())
        {
            findings.push_back({"client_rate_limits.per_ip", "rate-limit target must not be empty"});
            break;
        }
        if (policy.max_requests == 0U || policy.window_seconds == 0U || policy.window_seconds > max_window_seconds)
        {
            findings.push_back({"client_rate_limits.per_ip." + target, "rate-limit policy must be N>0 per 0<Ws<=3600"});
        }
    }
    for (auto const& [target, policy] : config.client_rate_limits().per_user)
    {
        if (target.empty())
        {
            findings.push_back({"client_rate_limits.per_user", "rate-limit target must not be empty"});
            break;
        }
        if (policy.max_requests == 0U || policy.window_seconds == 0U || policy.window_seconds > max_window_seconds)
        {
            findings.push_back(
                {"client_rate_limits.per_user." + target, "rate-limit policy must be N>0 per 0<Ws<=3600"});
        }
    }
    // Tier-override keys are re-validated here (not just at parse time) so a
    // programmatically-constructed Config cannot smuggle an unknown tier
    // name or out-of-range policy past validation.
    for (auto const& [tier, policy] : config.client_rate_limits().tier)
    {
        if (!http::rate_limit_tier_from_name(tier).has_value())
        {
            findings.push_back({"client_rate_limits.tier." + tier, "unknown rate-limit tier name"});
        }
        if (policy.max_requests == 0U || policy.window_seconds == 0U || policy.window_seconds > max_window_seconds)
        {
            findings.push_back({"client_rate_limits.tier." + tier, "rate-limit policy must be N>0 per 0<Ws<=3600"});
        }
    }
    if (config.client_rate_limits().default_per_ip.max_requests == 0U ||
        config.client_rate_limits().default_per_ip.window_seconds == 0U ||
        config.client_rate_limits().default_per_ip.window_seconds > max_window_seconds)
    {
        findings.push_back(
            {"client_rate_limits.default_per_ip", "default per-IP rate-limit policy must be N>0 per 0<Ws<=3600"});
    }

    // Log-modules config. The wildcard "*" sets the default; otherwise
    // the key is treated as a module name. Empty module names are
    // rejected so a stray blank line does not insert a default for
    // every (no-name) module.
    // Every level value, including off (silence the module entirely), is
    // legitimate, so only the module name is validated.
    for (auto const& entry : config.log_modules().levels)
    {
        if (entry.first.empty())
        {
            findings.push_back({"log_modules", "log module name must not be empty"});
            break;
        }
    }

    return findings;
}

auto is_valid(Config const& config) -> bool
{
    return validate(config).empty();
}

} // namespace merovingian::config
