// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <string>

namespace merovingian::database
{

// One device whose one-time key a request claims, for claim_one_time_keys. An empty `algorithm` takes any key.
struct OneTimeKeyClaim final
{
    std::string user_id{};
    std::string device_id{};
    std::string algorithm{};
};

} // namespace merovingian::database
