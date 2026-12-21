// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <string>

namespace merovingian::database
{

// One `admin_totp_secrets` row (migration 006, ADR-0881): an administrator's TOTP secret, sealed under a key derived
// from the master key (`crypto::seal_admin_totp_secret`), and the last RFC 6238 step a code was accepted for. The
// sealed text is safe to hold in ordinary memory; the secret is opened only to check a code and dropped with it.
struct PersistentAdminTotpSecret final
{
    std::string user_id{};
    std::string sealed_secret{};
    // 0 until a code is accepted. A code is accepted only for a later step, so a code is used once.
    std::uint64_t last_used_step{0U};
    std::uint64_t enrolled_at_ms{0U};
};

} // namespace merovingian::database
