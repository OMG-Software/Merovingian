// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

namespace merovingian::homeserver
{

// The result of `revoke_registration_token`.
enum class RegistrationTokenRevocation
{
    // The token and its row are gone, and the audit row is written.
    revoked,
    // No token has that ID.
    not_found,
    // The commit failed; the token is unchanged.
    failed,
};

} // namespace merovingian::homeserver
