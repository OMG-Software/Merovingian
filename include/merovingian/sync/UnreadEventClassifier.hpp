// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/sync/UnreadEventOutcome.hpp"

#include <cstdint>
#include <optional>
#include <string_view>

namespace merovingian::database
{
struct PersistentEvent;
} // namespace merovingian::database

namespace merovingian::sync
{

class EventReadBudget;

// Decides, for one user and one request, which events count towards unread notifications
// (R15, ADR-0205). count_unread_by_thread() asks it about every unread event; the homeserver's
// implementation (homeserver::PushRuleUnreadClassifier) evaluates the user's push rules. Build one
// per request and reuse it across rooms: an implementation may cache per-room facts, so its
// questions are not `const` and it is not safe to share between threads.
class UnreadEventClassifier
{
public:
    UnreadEventClassifier() = default;
    virtual ~UnreadEventClassifier() = default;
    UnreadEventClassifier(UnreadEventClassifier const&) = delete;
    UnreadEventClassifier(UnreadEventClassifier&&) = delete;
    auto operator=(UnreadEventClassifier const&) -> UnreadEventClassifier& = delete;
    auto operator=(UnreadEventClassifier&&) -> UnreadEventClassifier& = delete;

    // Each answer below may parse events the caller does not see, so it is charged to `reads` first (ADR-0904). When
    // `reads` refuses, the answer is the one that counts least, and the caller stops: it asks `reads.refused()` after
    // each call.

    // Only events after this stream position in `room_id` are counted; nullopt counts none. The caller counts nothing
    // at or below `floor`, so any position up to it may stand for an earlier one.
    [[nodiscard]] virtual auto counted_after(std::string_view room_id, std::uint64_t floor, EventReadBudget& reads)
        -> std::optional<std::uint64_t> = 0;

    // Whether the user may see `event` at all. An event the timeline withholds (history visibility,
    // a backfilled event from before the user's join) is never unread.
    [[nodiscard]] virtual auto visible(database::PersistentEvent const& event, EventReadBudget& reads) -> bool = 0;

    // What `event` (a client-format event object of `room_id`) counts as.
    [[nodiscard]] virtual auto classify(std::string_view room_id, canonicaljson::Value const& event,
                                        EventReadBudget& reads) -> UnreadEventOutcome = 0;
};

} // namespace merovingian::sync
