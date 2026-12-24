// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/RegistrationTokenTable.hpp"
#include "merovingian/homeserver/MintedRegistrationToken.hpp"
#include "merovingian/homeserver/RegistrationTokenRevocation.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace merovingian::homeserver
{

struct HomeserverRuntime;

// Registration tokens (`m.login.registration_token`, Matrix v1.19 "Token-authenticated registration"), minted by an
// administrator and kept in the database (migration 007, ADR-0886). Every token expires; CASA 1.1.2 (ASVS 2.3.1)
// requires an activation code to expire within 48 hours. Every function here reads or writes runtime state: call it
// with `runtime.mutex` held. None makes a network call or runs Argon2id.

// The longest lifetime a token may have: 48 hours (CASA 1.1.2). The store holds every row to the same cap.
inline constexpr auto max_registration_token_lifetime_ms = database::max_registration_token_lifetime_ms;
// The lifetime of a token minted without one: 24 hours, CASA's recommendation.
inline constexpr auto default_registration_token_lifetime_ms = std::uint64_t{24ULL * 60ULL * 60ULL * 1000ULL};
// The shortest lifetime a token may have: one minute.
inline constexpr auto min_registration_token_lifetime_ms = std::uint64_t{60ULL * 1000ULL};
// The largest use limit a token may carry. 0 means no use limit.
inline constexpr auto max_registration_token_uses = std::uint64_t{100000U};

// The clock registration tokens are judged by, in milliseconds since the Unix epoch: the wall clock, or
// `runtime.test_registration_token_clock_ms` when a test has pinned it (never outside tests).
[[nodiscard]] auto registration_token_clock_ms(HomeserverRuntime const& runtime) -> std::uint64_t;

// Draws a new token (32 random bytes, URL-safe base64 without padding: 43 characters of the spec's opaque identifier
// grammar) and stores its keyed hash with a fresh token ID, `created_by`, an expiry `lifetime_ms` from now and the use
// limit `uses_allowed` (0 for none). `refused` when `lifetime_ms` is outside [min, max] or `uses_allowed` is over
// `max_registration_token_uses`; `failed` when no randomness, no token key (no master key) or the commit fails;
// `full` at the store's cap. The token is in the result only when it was stored. The durable audit row
// `admin.registration_token.minted` (actor `created_by`, target the token ID) commits with the token.
[[nodiscard]] auto mint_registration_token(HomeserverRuntime& runtime, std::string_view created_by,
                                           std::uint64_t lifetime_ms, std::uint64_t uses_allowed)
    -> MintedRegistrationToken;

// Deletes the token `token_id`, with the durable audit row `admin.registration_token.revoked` (actor `revoked_by`) in
// the same transaction. A revoked token registers nothing more; accounts it already created stay.
[[nodiscard]] auto revoke_registration_token(HomeserverRuntime& runtime, std::string_view revoked_by,
                                             std::string_view token_id) -> RegistrationTokenRevocation;

// Whether `token` would register an account now: a stored token, not expired and not used up. Changes nothing (the
// `/validity` endpoint). False for an empty token or when no token key is available.
[[nodiscard]] auto registration_token_is_valid(HomeserverRuntime const& runtime, std::string_view token) -> bool;

// Takes one use of `token` for an account about to be created: the token must be valid now, and its completed uses
// are counted up by one in the database before this returns. The token ID, or nullopt (and nothing changes) when the
// token is not valid or the commit fails. A caller whose account is then not created gives the use back with
// `release_registration_token_use`.
[[nodiscard]] auto claim_registration_token_use(HomeserverRuntime& runtime, std::string_view token)
    -> std::optional<std::string>;

// Whether a use already taken by `claim_registration_token_use` may still create its account: the token `token_id` is
// still stored (not revoked) and not expired. Registration asks this again, under the lock, after the password hash
// and just before the account commits, because the lock is released while the password is hashed and a revoke or the
// expiry can come in that time. Its use count is not judged: the claimed use is already in it.
[[nodiscard]] auto registration_token_use_still_holds(HomeserverRuntime const& runtime, std::string_view token_id)
    -> bool;

// Gives back a use taken by `claim_registration_token_use` for an account that was not created. Does nothing when the
// token is gone (revoked meanwhile) or has no use counted; a failed commit is logged and leaves the use counted, which
// errs towards fewer registrations.
auto release_registration_token_use(HomeserverRuntime& runtime, std::string_view token_id) -> void;

// Tests only (ADR-0886): when `config.security().registration.test_seed_token` is set, stores that token as an
// ordinary one (default lifetime, no use limit) unless the store already holds it. Config parsing has no key that sets
// the field, so a server started from a configuration file never seeds a token. Called once by `start_runtime`. False
// only when a seed was asked for and could not be stored.
[[nodiscard]] auto seed_registration_token_for_tests(HomeserverRuntime& runtime) -> bool;

} // namespace merovingian::homeserver
