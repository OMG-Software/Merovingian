// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <atomic>

namespace merovingian::homeserver
{

// What the background send of a reset mail tells the record of its address (ADR-0973).
struct PasswordResetMailFate final
{
    // The relay was never handed a byte of the message, so nobody can have received it. Goes from false to true once.
    std::atomic<bool> never_left{false};
};

} // namespace merovingian::homeserver
