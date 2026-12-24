// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/federation/DispatchDestinationRecord.hpp"
#include "merovingian/federation/DispatchQueueEntry.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <limits>
#include <optional>
#include <queue>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace merovingian::federation
{

// Chooses, one at a time, which queued transactions of the dispatch worker give up their places (ADR-0948). It reads
// the queue once, when it is made, so that however many places a batch needs, the queue is not walked for each.
//
// Never a `/send` to a proven destination: names that somebody invents must not cost a server that answers what was
// accepted for it (ADR-0948). An invite is not proven, whoever it goes to (ADR-0945).
//
// The largest holder always gives first, and gives its newest, which shares a bound out fairly: first between the
// destinations that have answered before and those that never did, then between the domains, then between the
// destinations of a domain. Of holders of the same size the one that answered longest ago gives first, and of domains
// of the same size the one whose transaction has been queued longest.
//
// Anybody can invent names under a server's domain, so within a domain a name that never answered is given only what is
// held for others that never did.
//
// It answers positions in the queue and keeps references into it and into the records: both must outlive it, and the
// queue must not change. Used under the worker's mutex.
class DispatchEvictionPlan final
{
public:
    // The slots of what is not in the queue, in flight or admitted from the batch before, count although nothing can
    // be taken for them.
    DispatchEvictionPlan(std::deque<DispatchQueueEntry> const& queue,
                         std::unordered_map<std::string, DispatchDestinationRecord> const& destinations);

    // Counts a transaction admitted since the plan was made, for which `record` has the slots already.
    auto count_admitted(DispatchQueueEntry const& entry, DispatchDestinationRecord const& record) -> void;

    // The newest transaction to a name that never answered and has had its try; anywhere, or in one domain.
    [[nodiscard]] auto take_tried_in_vain() -> std::optional<std::size_t>;
    [[nodiscard]] auto take_tried_in_vain(std::string_view domain) -> std::optional<std::size_t>;
    // A transaction that counts against the share of the destinations that are not proven.
    [[nodiscard]] auto take_unproven() -> std::optional<std::size_t>;
    // The same, but only from a domain that holds more than `newcomer_slots`: for a domain that has none.
    [[nodiscard]] auto take_unproven_surplus(std::size_t newcomer_slots) -> std::optional<std::size_t>;
    // The same in one domain, for a destination there that has answered before or never has.
    [[nodiscard]] auto take_unproven(std::string_view domain, bool for_answered) -> std::optional<std::size_t>;

    // Leaves transactions taken before in the queue after all. The plan may not offer them again.
    auto keep(std::vector<std::size_t> const& positions) -> void;

    // All positions taken, ascending.
    [[nodiscard]] auto taken() const -> std::vector<std::size_t>;

private:
    // The larger gives first: by slots held, then the one not proven, then the older answer, then the older
    // transaction.
    using HolderRank = std::tuple<std::size_t, bool, std::uint64_t, std::size_t>;
    // By slots held, then the older transaction.
    using DomainRank = std::pair<std::size_t, std::size_t>;

    struct Holder;
    struct Domain;

    // What one destination holds that is not proven.
    struct Holder final
    {
        DispatchDestinationRecord const* record{nullptr};
        Domain* domain{nullptr};
        std::size_t slots{0U};
        // Ascending, so the newest is the last.
        std::vector<std::size_t> positions{};
    };

    // The holders of one group in one domain. The ranks in the queue can be out of date. They fall, except that
    // `count_admitted` raises them, which adds the new one, and `keep`, after which the holder only gives later than it
    // would.
    struct Share final
    {
        std::size_t slots{0U};
        // The position of the oldest transaction queued.
        std::size_t first{std::numeric_limits<std::size_t>::max()};
        std::priority_queue<std::pair<HolderRank, Holder*>> holders{};
    };

    struct Domain final
    {
        std::vector<std::size_t> tried_in_vain{};
        // By whether the destination has answered before.
        std::array<Share, 2U> unproven{};
    };

    [[nodiscard]] static auto rank_of(Holder const& holder) -> HolderRank;
    [[nodiscard]] static auto rank_of(Share const& share) -> DomainRank;
    // Its slots are what the record has when it is made.
    [[nodiscard]] auto holder_of(std::string_view destination, DispatchDestinationRecord const& record) -> Holder&;
    [[nodiscard]] auto take_newest(std::vector<std::size_t>& positions) -> std::optional<std::size_t>;
    [[nodiscard]] auto take_from(Share& share) -> std::optional<std::size_t>;
    [[nodiscard]] auto take_unproven_of(bool answered, std::size_t least_held) -> std::optional<std::size_t>;
    auto mark_taken(std::size_t position) -> void;

    std::deque<DispatchQueueEntry> const& queue_;
    std::unordered_map<std::string_view, Holder> holders_{};
    std::unordered_map<std::string_view, Domain> domains_{};
    // By position in the queue; null for what cannot be taken.
    std::vector<Holder*> holder_at_{};
    std::vector<bool> taken_{};
    std::vector<std::size_t> tried_in_vain_{};
    // By whether the destination has answered before, as in Domain.
    std::array<std::size_t, 2U> unproven_slots_{};
    std::array<std::priority_queue<std::pair<DomainRank, Domain*>>, 2U> unproven_domains_{};
};

// Whether a transaction to a name that never answered has had its try. An invite shows it by its own count, because its
// failures are not the server's (ADR-0945).
[[nodiscard]] auto tried_in_vain(DispatchQueueEntry const& entry,
                                 DispatchDestinationRecord const& record) noexcept -> bool;

} // namespace merovingian::federation
