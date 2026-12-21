// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/PersistentRegistrationToken.hpp"
#include "merovingian/database/RegistrationTokenStoreOutcome.hpp"

#include <string>

namespace merovingian::homeserver
{

// What `mint_registration_token` made (ADR-0881). `token` is the secret the administrator hands out; it is shown in
// this one answer and never stored or logged. `row` is what the store holds. Both are empty unless `outcome` is
// `stored`.
struct MintedRegistrationToken final
{
    database::RegistrationTokenStoreOutcome outcome{database::RegistrationTokenStoreOutcome::failed};
    std::string token{};
    database::PersistentRegistrationToken row{};
};

} // namespace merovingian::homeserver
