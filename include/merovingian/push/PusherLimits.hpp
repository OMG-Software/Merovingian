// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>

namespace merovingian::push
{

// What a pusher may hold beside its app_id and pushkey, whose limits the specification sets. Every message copies the
// pushers of its recipients, and the deliveries that wait keep what the gateway is to be sent (ADR-0978). The
// `default_payload` that a client registers for APNs takes some 100 bytes.
//
// The members of `data` other than `url` and `format`, as JSON text. Longer ones that an earlier version stored are not
// sent to the gateway.
inline constexpr auto max_pusher_extra_data_bytes = std::size_t{4U} * 1024U;
// Each of its other texts: the names, the language, the profile tag, the URL and the format.
inline constexpr auto max_pusher_text_bytes = std::size_t{2U} * 1024U;

} // namespace merovingian::push
