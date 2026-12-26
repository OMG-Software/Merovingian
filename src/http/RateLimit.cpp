// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/http/RateLimit.hpp"

#include "merovingian/http/RateLimitConfig.hpp"
#include "merovingian/http/RateLimitPolicy.hpp"
#include "merovingian/http/RateLimitTier.hpp"

#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace merovingian::http
{
namespace
{
    [[nodiscard]] auto starts_with(std::string_view value, std::string_view prefix) noexcept -> bool
    {
        return value.size() >= prefix.size() && value.substr(0U, prefix.size()) == prefix;
    }

    // Built-in per-endpoint refinements WITHIN a tier. Kept in sync with the
    // literal maps in default_client_rate_limit_config(). Thumbnail requests
    // are cheap individually but arrive in bursts while a client renders a
    // room, so they use a higher cap than other media operations.
    [[nodiscard]] auto builtin_per_ip_refinement(std::string_view target) noexcept -> std::optional<RateLimitPolicy>
    {
        if (starts_with(target, "/_matrix/client/v3/keys/") || starts_with(target, "/_matrix/client/v3/devices"))
        {
            return RateLimitPolicy{120U, 60U};
        }
        if (starts_with(target, "/_matrix/client/v3/search"))
        {
            return RateLimitPolicy{20U, 60U};
        }
        // ADR-0981: listing the room directory needs no account, and works through the rooms under the runtime lock.
        if (starts_with(target, "/_matrix/client/v3/publicRooms"))
        {
            return RateLimitPolicy{120U, 60U};
        }
        if (starts_with(target, "/_matrix/client/v1/media/thumbnail/") ||
            starts_with(target, "/_matrix/media/v3/thumbnail/"))
        {
            return RateLimitPolicy{240U, 60U};
        }
        // ADR-0826: a client polls and restarts a delayed event on a timer, so the management and lookup paths
        // take a higher per-address cap than the generic tier.
        if (starts_with(target, "/_matrix/client/v1/delayed_events/") ||
            starts_with(target, "/_matrix/client/unstable/org.matrix.msc4140/delayed_events/"))
        {
            return RateLimitPolicy{3000U, 60U};
        }
        return std::nullopt;
    }

} // namespace

auto rate_limit_tier_for(std::string_view target) noexcept -> RateLimitTier
{
    // One greppable classification table. Method-agnostic on purpose: a GET
    // against /login is the same enumeration surface as a POST, and the
    // /requestToken family spans several parents
    // (/account/3pid/email|msisdn/requestToken, /register/*/requestToken),
    // so it is matched by suffix. The OAuth 2.0 endpoints and pages (client registration, the authorisation and
    // token endpoints, the account pages) are unauthenticated credential surfaces like /login and /register; the two
    // `auth_metadata` paths are not among them and stay generic (ADR-0775).
    if (starts_with(target, "/_matrix/client/v3/login") || starts_with(target, "/_matrix/client/v3/refresh") ||
        starts_with(target, "/_matrix/client/v3/register") || starts_with(target, "/_matrix/client/v1/register") ||
        starts_with(target, "/_merovingian/oauth2/") || starts_with(target, "/_merovingian/account") ||
        target.find("/requestToken") != std::string_view::npos || target.find("/submitToken") != std::string_view::npos)
    {
        return RateLimitTier::auth_sensitive;
    }
    if (starts_with(target, "/_matrix/media/") || starts_with(target, "/_matrix/client/v1/media/"))
    {
        return RateLimitTier::media;
    }
    if (starts_with(target, "/_matrix/client/v3/sync") ||
        starts_with(target, "/_matrix/client/unstable/org.matrix.msc4186/sync") ||
        starts_with(target, "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync"))
    {
        return RateLimitTier::sync;
    }
    if (starts_with(target, "/_matrix/federation/"))
    {
        return RateLimitTier::federation;
    }
    if (starts_with(target, "/_merovingian/admin/"))
    {
        return RateLimitTier::admin;
    }
    return RateLimitTier::generic;
}

auto rate_limit_tier_name(RateLimitTier tier) noexcept -> std::string_view
{
    switch (tier)
    {
    case RateLimitTier::auth_sensitive:
        return "auth_sensitive";
    case RateLimitTier::media:
        return "media";
    case RateLimitTier::sync:
        return "sync";
    case RateLimitTier::federation:
        return "federation";
    case RateLimitTier::admin:
        return "admin";
    case RateLimitTier::generic:
        return "generic";
    }
    std::unreachable();
}

auto rate_limit_tier_from_name(std::string_view name) noexcept -> std::optional<RateLimitTier>
{
    if (name == "auth_sensitive")
    {
        return RateLimitTier::auth_sensitive;
    }
    if (name == "media")
    {
        return RateLimitTier::media;
    }
    if (name == "sync")
    {
        return RateLimitTier::sync;
    }
    if (name == "federation")
    {
        return RateLimitTier::federation;
    }
    if (name == "admin")
    {
        return RateLimitTier::admin;
    }
    if (name == "generic")
    {
        return RateLimitTier::generic;
    }
    return std::nullopt;
}

auto rate_limit_tier_default(RateLimitTier tier) noexcept -> RateLimitPolicy
{
    switch (tier)
    {
    case RateLimitTier::auth_sensitive:
        return {20U, 60U};
    case RateLimitTier::media:
        return {120U, 60U};
    case RateLimitTier::sync:
    case RateLimitTier::federation:
        return {3000U, 60U};
    case RateLimitTier::generic:
        return {600U, 60U};
    case RateLimitTier::admin:
        return {30U, 60U};
    }
    std::unreachable();
}

auto rate_limit_policy_is_valid(RateLimitPolicy const& policy) noexcept -> bool
{
    return policy.max_requests > 0U && policy.window_seconds > 0U && policy.window_seconds <= 3600U;
}

auto endpoint_default_rate_limit([[maybe_unused]] std::string_view method, std::string_view target) noexcept
    -> RateLimitPolicy
{
    // `method` is retained for source compatibility; classification is
    // method-agnostic (see rate_limit_tier_for). Built-in refinements win
    // over the tier default so keys/devices and publicRooms keep 120/min and search 20/min.
    if (auto const refinement = builtin_per_ip_refinement(target); refinement.has_value())
    {
        return *refinement;
    }
    return rate_limit_tier_default(rate_limit_tier_for(target));
}

auto default_client_rate_limit_config() noexcept -> RateLimitConfig
{
    // Operational defaults, expressed through tiers: 20/min per IP for the
    // auth-sensitive tier (login/register/refresh/requestToken), 5/min per
    // user for login, 120/min for keys/devices, publicRooms and media, 20/min for search,
    // and 240/min for thumbnail bursts. Federation routes on the client
    // listener and sync use 3,000/min, generic routes use 600/min, and
    // /_merovingian/admin/* remains 30/min —
    // operator-only, low-volume, but still throttled against brute-force
    // token guessing. Search remains at 20/min per IP: each request can do
    // real work (a bounded in-memory scan of the
    // caller's joined-room events, capped by
    // ClientApiLimits::max_search_events_scanned) rather than a cheap lookup,
    // so it is throttled tighter than the generic fallback. The tier defaults
    // themselves live in rate_limit_tier_default(); endpoint refinements are
    // seeded here.
    return RateLimitConfig{
        .builtin_per_ip =
            {
                             {"/_matrix/client/v3/keys/", {120U, 60U}},
                             {"/_matrix/client/v3/devices", {120U, 60U}},
                             {"/_matrix/client/v3/search", {20U, 60U}},
                             {"/_matrix/client/v3/publicRooms", {120U, 60U}},
                             {"/_matrix/client/v1/media/thumbnail/", {240U, 60U}},
                             {"/_matrix/media/v3/thumbnail/", {240U, 60U}},
                             // ADR-0826: management and lookup of a delayed event, both prefixes.
                {"/_matrix/client/v1/delayed_events/", {3000U, 60U}},
                             {"/_matrix/client/unstable/org.matrix.msc4140/delayed_events/", {3000U, 60U}},
                             },
        .builtin_per_user =
            {
                             {"/_matrix/client/v3/login", {5U, 60U}},
                             // CS8 (ADR-0548): a login token hands a session to another device. A UIA flow is two
                // requests (challenge, then password), so 4 a minute is one flow and one retry.
                {"/_matrix/client/v1/login/get_token", {4U, 60U}},
                             // ADR-0213: every uncached preview is an outbound fetch the
                // user causes, so previews have their own per-user cap.
                {"/_matrix/client/v1/media/preview_url", {30U, 60U}},
                             {"/_matrix/media/v3/preview_url", {30U, 60U}},
                             // ADR-0212: the spec asks servers to limit "the rate of
                // requests to create mxc:// URIs" as well as how many are pending.
                {"/_matrix/media/v1/create", {30U, 60U}},
                             // C26 (ADR-0686): trust_safety::route() declares 20 reports a minute and nothing read it. A
                // report is a durable audit row, so each user is held to it (per user, normalised route).
                {"/_matrix/client/v3/users/{userId}/report", {20U, 60U}},
                             {"/_matrix/client/v3/rooms/{roomId}/report/{eventId}", {20U, 60U}},
                             // ADR-0826: a user restarts a delayed event about every 5 seconds per call, so 120 a
                // minute is generous for management and lookup; scheduling is one request per call join.
                {"/_matrix/client/v1/delayed_events/", {120U, 60U}},
                             {"/_matrix/client/unstable/org.matrix.msc4140/delayed_events/", {120U, 60U}},
                             {"/_matrix/client/v3/rooms/{roomId}/delayed_event/", {60U, 60U}},
                             {"/_matrix/client/unstable/org.matrix.msc4140/rooms/{roomId}/delayed_event/", {60U, 60U}},
                             // ADR-0829: a call join asks one token per server in the call, and a reconnect asks
                // again; each token for this server's SFU may cost a call to LiveKit.
                {"/_matrix/client/v1/rtc/livekit/get_token", {60U, 60U}},
                             {"/_matrix/client/unstable/io.element.msc4195/rtc/livekit/get_token", {60U, 60U}},
                             // ADR-0832: a client delegates its leave once per call join and again when it
                // replaces the delayed event; each stored delegation costs the job a call to LiveKit every 30 s.
                {"/_matrix/client/v1/rtc/livekit/delegate_delayed_leave", {30U, 60U}},
                             {"/_matrix/client/unstable/io.element.msc4195/rtc/livekit/delegate_delayed_leave", {30U, 60U}},
                             },
        .default_per_ip = {600U, 60U},
    };
}

auto rate_limit_summary(RateLimitPolicy const& policy) -> std::string
{
    return "HTTP rate limit: max_requests=" + std::to_string(policy.max_requests) +
           " window_seconds=" + std::to_string(policy.window_seconds);
}

} // namespace merovingian::http
