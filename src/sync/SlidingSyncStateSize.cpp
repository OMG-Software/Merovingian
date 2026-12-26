// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/sync/SlidingSyncStateSize.hpp"

#include "merovingian/sync/SlidingSyncParser.hpp"

#include <string>
#include <unordered_map>
#include <unordered_set>

namespace merovingian::sync
{
namespace
{

    // The array of buckets, which grows with the entries and does not shrink with them.
    template <typename Container>
    [[nodiscard]] auto bucket_bytes(Container const& entries) noexcept -> std::uint64_t
    {
        return entries.bucket_count() * sizeof(void*);
    }

    [[nodiscard]] auto bytes_of(std::unordered_map<std::string, std::uint64_t> const& entries) noexcept -> std::uint64_t
    {
        auto total = bucket_bytes(entries);
        for (auto const& [key, value] : entries)
        {
            total += retained_node_bytes + retained_string_bytes(key) + sizeof(value);
        }
        return total;
    }

    [[nodiscard]] auto bytes_of(std::unordered_set<std::string> const& entries) noexcept -> std::uint64_t
    {
        auto total = bucket_bytes(entries);
        for (auto const& entry : entries)
        {
            total += retained_node_bytes + retained_string_bytes(entry);
        }
        return total;
    }

    [[nodiscard]] auto bytes_of(
        std::unordered_map<std::string, std::unordered_set<std::string>> const& entries) noexcept -> std::uint64_t
    {
        auto total = bucket_bytes(entries);
        for (auto const& [key, values] : entries)
        {
            total += retained_node_bytes + retained_string_bytes(key) + sizeof(std::unordered_set<std::string>) +
                     bytes_of(values);
        }
        return total;
    }

    [[nodiscard]] auto bytes_of(ExtensionScopeHistory const& history) noexcept -> std::uint64_t
    {
        return bytes_of(history.typing_rooms) + bytes_of(history.receipt_rooms) + bytes_of(history.receipt_floors) +
               bytes_of(history.account_data_rooms);
    }

    // The fields that the acknowledged and the pending state share.
    template <typename State>
    [[nodiscard]] auto common_bytes(State const& state) noexcept -> std::uint64_t
    {
        return sizeof(State) + state.list_prev_windows.retained_bytes() + bytes_of(state.rooms_seen) +
               bytes_of(state.lazy_members_sent) + bytes_of(state.sticky_delivered) +
               bytes_of(state.extension_scope_history) + bytes_of(state.room_timeline_limits) +
               sliding_sync_retained_bytes(state.list_configs);
    }

} // namespace

auto retained_string_bytes(std::string_view text) noexcept -> std::uint64_t
{
    constexpr auto held_in_place = std::size_t{15U};
    return sizeof(std::string) + (text.size() > held_in_place ? text.size() + 1U : 0U);
}

auto sliding_sync_state_bytes(SlidingSyncConnectionState const& state) noexcept -> std::uint64_t
{
    auto total = common_bytes(state);
    if (state.pending_response.has_value())
    {
        auto const& pending = *state.pending_response;
        total += common_bytes(pending) + retained_string_bytes(pending.request_pos) +
                 retained_string_bytes(pending.response_pos) + bytes_of(pending.expansions_answered);
    }
    return total;
}

} // namespace merovingian::sync
