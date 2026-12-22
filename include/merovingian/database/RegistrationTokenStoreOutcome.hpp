// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

namespace merovingian::database
{

// What `store_registration_token` did (ADR-0886).
enum class RegistrationTokenStoreOutcome
{
    // The row is in the database and in memory.
    stored,
    // `max_registration_tokens` unexpired tokens are held, used up or not; nothing was written.
    full,
    // The row is not storable, or its token ID or hash is held; nothing was written.
    refused,
    // The commit failed; memory is unchanged.
    failed,
};

} // namespace merovingian::database
