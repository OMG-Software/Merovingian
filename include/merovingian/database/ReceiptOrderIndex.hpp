// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>

namespace merovingian::database
{

// The receipt rows in the order they were set, twice: those of remote users, which the table's limit evicts oldest
// first (ADR-0652), and each (room, user)'s threaded ones, which that user's own limit evicts oldest first (ADR-0737).
// An entry is a row's stream position and its place in the row vector, so the row to evict is read without a search
// (ADR-0959).
//
// It has the trust rule of the other row indexes (ADR-0603): it is used only while it was built for exactly the
// vector's current row count, and here also for the current local server name, which decides who is remote.
//
// Not thread-safe: the store's owner serialises access (the runtime lock).
class ReceiptOrderIndex final
{
public:
    // Stream position, then place in the row vector.
    using Entry = std::pair<std::uint64_t, std::size_t>;
    using Entries = std::set<Entry>;

    // What the index needs to know of a row.
    struct Row final
    {
        std::uint64_t stream_id{0U};
        // The key of its (room, user) group.
        std::string group{};
        bool remote{false};
        bool threaded{false};
    };

    [[nodiscard]] auto in_step(std::size_t row_count, std::string_view local_server_name) const noexcept -> bool;

    // Forgets everything. The rows are then given to `add` one after the other, and `built_for` says when it is done.
    auto clear() -> void;
    auto built_for(std::size_t row_count, std::string_view local_server_name) -> void;

    // `row` is now at `position`. Does not change what the index is in step with.
    auto add(Row const& row, std::size_t position) -> void;

    // `row` is no longer at `position`.
    auto remove(Row const& row, std::size_t position) -> void;

    [[nodiscard]] auto remote() const noexcept -> Entries const&;

    // The threaded rows of one (room, user), oldest first. Empty for a group without one.
    [[nodiscard]] auto threaded(std::string const& group) const -> Entries const&;

private:
    Entries m_remote{};
    std::unordered_map<std::string, Entries> m_threaded{};
    std::size_t m_indexed_rows{0U};
    std::string m_indexed_server{};
};

} // namespace merovingian::database
