// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <string>

namespace merovingian::database
{

// Migration 007 (ADR-0886): one registration token an administrator minted (`registration_tokens`). The token itself
// is never stored: `token_hash` is its keyed hash (`auth::hash_registration_token`). `token_id` is a public handle
// for listing and revoking, never usable to register. Times are wall-clock milliseconds since the Unix epoch. A token
// registers an account while `now < expires_ms` and, when `uses_allowed` is not 0, `uses_completed < uses_allowed`.
// `uses_allowed` 0 means no use limit; the expiry always applies. A row changes only through RegistrationTokenStore.
struct PersistentRegistrationToken final
{
    std::string token_id{};
    std::string token_hash{};
    std::string created_by{};
    std::uint64_t created_ms{0U};
    std::uint64_t expires_ms{0U};
    std::uint64_t uses_allowed{0U};
    std::uint64_t uses_completed{0U};
};

} // namespace merovingian::database
