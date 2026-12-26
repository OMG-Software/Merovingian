// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>

namespace merovingian::database
{

// Says whether a user's global account data is still what it was when something was made from it (ADR-0979).
//
// What keeps a parsed form of a row keeps the revision it was made at, and uses the form only while of() still gives
// the same one. So nothing has to be told to forget, and no writer can leave that out: the rows change only through
// PersistentStore.cpp's put_account_data_row and rebuild_account_data_index, and those two change the revision.
class AccountDataRevisions final
{
public:
    struct Revision final
    {
        // Another number for each load of the rows, in any store of the process.
        std::uint64_t load{0U};
        // The writes to the user's global rows since then.
        std::uint64_t writes{0U};

        [[nodiscard]] auto operator==(Revision const&) const noexcept -> bool = default;
    };

    AccountDataRevisions() noexcept;

    [[nodiscard]] auto of(std::string_view user_id) const -> Revision;

    // The rows were loaded, or changed in a way that names no user.
    auto loaded() noexcept -> void;
    auto written(std::string const& user_id) -> void;

private:
    std::uint64_t m_load;
    std::unordered_map<std::string, std::uint64_t> m_writes{};
};

} // namespace merovingian::database
