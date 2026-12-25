// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>

namespace merovingian::homeserver
{

// What became of an attempt to retain a PDU for a retry (retain_pdu).
enum class PduRetention : std::uint8_t
{
    retained,
    // No server to ask for its history, or no other server's PDU may give way to it.
    refused,
    // The database did not take the row.
    not_written,
};

} // namespace merovingian::homeserver
