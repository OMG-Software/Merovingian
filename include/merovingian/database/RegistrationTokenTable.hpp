// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/PersistentRegistrationToken.hpp"
#include "merovingian/database/StateGroupKeyHash.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace merovingian::database
{

// The most rows `registration_tokens` holds. A mint first drops every row that can no longer register, so the cap
// counts tokens that are still usable; a mint past it is refused, never an eviction (ADR-0886).
inline constexpr auto max_registration_tokens = std::size_t{1024U};
// Caps on a row's text fields, enforced where a row is stored and where it is read back.
inline constexpr auto max_registration_token_id_bytes = std::size_t{64U};
inline constexpr auto max_registration_token_creator_bytes = std::size_t{255U};

// Whether `row` may be stored: a token ID of lowercase hex digits within its cap; a hash of the registration-token
// prefix and exactly `auth::registration_token_hash_digest_hex_size` lowercase hex digits; a creator with no NUL byte
// within its cap; an expiry after the creation time; and, with a use limit, no more uses completed than allowed.
[[nodiscard]] auto registration_token_is_storable(PersistentRegistrationToken const& row) noexcept -> bool;

// Whether `row` can register an account at `now_ms`: before its expiry and, with a use limit, not used up.
[[nodiscard]] auto registration_token_is_live(PersistentRegistrationToken const& row, std::uint64_t now_ms) noexcept
    -> bool;

// The in-memory copy of `registration_tokens` (migration 007, ADR-0886). The class owns the rows and shows them
// read-only, so a writer that bypasses it does not compile and its indexes cannot drift from the rows. Indexes: by
// token ID and by token hash. The table has no lock: in main the caller holds `runtime.mutex`. A pointer it returns is
// valid until the next write. Copy and move are defaulted: the indexes hold positions into the vector.
class RegistrationTokenTable final
{
public:
    // The row for `token_id`, or nullptr.
    [[nodiscard]] auto find(std::string_view token_id) const -> PersistentRegistrationToken const*;
    // The row whose hash is `token_hash`, or nullptr.
    [[nodiscard]] auto find_by_hash(std::string_view token_hash) const -> PersistentRegistrationToken const*;
    // How many rows can register an account at `now_ms`.
    [[nodiscard]] auto live_count(std::uint64_t now_ms) const noexcept -> std::size_t;
    [[nodiscard]] auto size() const noexcept -> std::size_t
    {
        return m_rows.size();
    }
    // Every row, in insertion order.
    [[nodiscard]] auto rows() const noexcept -> std::vector<PersistentRegistrationToken> const&
    {
        return m_rows;
    }

    // The remaining members are for the store functions (RegistrationTokenStore.hpp) and hydration only.

    // Adds `row`. False, and nothing changes, when it is not storable or its token ID or hash is held.
    auto insert(PersistentRegistrationToken row) -> bool;
    // Sets the completed uses of the row for `token_id`. False when absent, or when the count breaks the use limit.
    auto set_uses_completed(std::string_view token_id, std::uint64_t uses_completed) -> bool;
    // Removes the row for `token_id`. False when absent.
    auto erase(std::string_view token_id) -> bool;
    // Removes every row that cannot register at `now_ms`, returning how many.
    auto erase_dead(std::uint64_t now_ms) -> std::size_t;
    // Removes every row, for hydration.
    auto clear() noexcept -> void;

private:
    template <typename Value>
    using KeyedBy = std::unordered_map<std::string, Value, detail::StateGroupKeyHash, std::equal_to<>>;

    // Rebuilds both position indexes from the rows.
    auto reindex() -> void;

    std::vector<PersistentRegistrationToken> m_rows{};
    // Token ID -> position in `m_rows`.
    KeyedBy<std::size_t> m_by_id{};
    // `std::hash` of the token hash -> positions in `m_rows`. A DIGEST index (ADR-0488): it only narrows, and
    // `find_by_hash` confirms every candidate with `crypto::constant_time_equal`.
    std::unordered_multimap<std::size_t, std::size_t> m_by_hash_digest{};
};

} // namespace merovingian::database
