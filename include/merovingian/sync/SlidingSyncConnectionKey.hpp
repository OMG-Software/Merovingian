// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <string>
#include <string_view>

namespace merovingian::sync
{

// The key of a connection in SlidingSyncConnectionTable: user, device and conn_id, each with its length in front. A
// plain "user/device/conn" join is ambiguous, for a device ID may hold '/': the connections of device "A/B" would carry
// the prefix of device "A". The keys of a user, and those of a device, are therefore exactly the ones with its prefix.

[[nodiscard]] auto sliding_sync_user_prefix(std::string_view user) -> std::string;
[[nodiscard]] auto sliding_sync_device_prefix(std::string_view user, std::string_view device_id) -> std::string;
[[nodiscard]] auto sliding_sync_connection_key(std::string_view user, std::string_view device_id,
                                               std::string_view conn_id) -> std::string;

// The user prefix that `key` starts with; the whole key when it has none.
[[nodiscard]] auto sliding_sync_user_prefix_of(std::string_view key) -> std::string_view;

} // namespace merovingian::sync
