// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>

namespace merovingian::push
{

enum class PushRetryAdmission : std::uint8_t
{
    queued,
    // Queued, and the newest retry of a sender with more of them in the full queue, or in the recipient's full share
    // of it, was dropped for it (ADR-0978).
    queued_in_place_of_another,
    // push_retry_max_retries retries have already been made.
    gave_up,
    // The queue, or the recipient's share of it, is full, and no sender has more of it than this one.
    queue_full,
};

} // namespace merovingian::push
