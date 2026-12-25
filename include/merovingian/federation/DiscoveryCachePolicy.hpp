// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

namespace merovingian::federation
{

// Which cached results a lookup may be answered from.
enum class DiscoveryCachePolicy
{
    // Any fresh entry, a remembered failure included: for callers that can
    // afford to refuse a destination for the cache lifetime (key resolution,
    // appservice and push delivery, where a failure is retried by the queue).
    remember_failures,
    // As remember_failures, but a destination that was found without a .well-known answer is served only if .well-known
    // was waited for as long as this caller would. Others take ten seconds for enough. For a key without which an event
    // is lost (ADR-0941): the same wrong place for the rest of the lifetime is worse than another wait.
    own_well_known_wait,
    // A fresh success only. A remembered failure is ignored and the network
    // asked again, so a client's retry after the destination recovers is not
    // refused for the rest of the lifetime: the federated join and the other
    // outbound calls a client request triggers, and outbound delivery, which
    // its own backoff paces (ADR-0749).
    successes_only,
};

} // namespace merovingian::federation
