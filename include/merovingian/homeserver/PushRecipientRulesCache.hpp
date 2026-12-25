// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/AccountDataRevisions.hpp"
#include "merovingian/homeserver/PushFanoutBudget.hpp"
#include "merovingian/homeserver/PushRecipientRules.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <list>
#include <string>
#include <string_view>
#include <unordered_map>

namespace merovingian::database
{
struct PersistentStore;
}

namespace merovingian::homeserver
{

// The parsed push rules and ignore lists of the users that events were judged for last (ADR-0979). Every message judges
// every local member of its room under runtime.mutex, and parsing what the members stored was most of that.
//
// Nothing tells the cache that a row changed. An entry is used only while the user's account data has the revision that
// it was made at (database::account_data_revision). Guarded by runtime.mutex.
class PushRecipientRulesCache final
{
public:
    // The memory its entries may take, as estimated from their contents.
    static constexpr std::size_t default_capacity{128U * 1024U * 1024U};

    struct Found final
    {
        // Valid until the next call.
        std::reference_wrapper<PushRecipientRules const> rules;
        // False when the event's budget could not pay for the user's own rules. `rules` then holds the server's
        // defaults, and an ignore list with just the sender if the user's list seems to name them.
        bool own{true};
    };

    explicit PushRecipientRulesCache(std::size_t capacity = default_capacity) noexcept;
    ~PushRecipientRulesCache() = default;
    PushRecipientRulesCache(PushRecipientRulesCache const&) = delete;
    PushRecipientRulesCache(PushRecipientRulesCache&&) = delete;
    auto operator=(PushRecipientRulesCache const&) -> PushRecipientRulesCache& = delete;
    auto operator=(PushRecipientRulesCache&&) -> PushRecipientRulesCache& = delete;

    // What decides whether an event of `sender` notifies `user_id`.
    [[nodiscard]] auto find(database::PersistentStore const& store, std::string_view user_id, std::string_view sender,
                            std::size_t max_user_rules, PushFanoutBudget& budget) -> Found;

    // Users whose rules were parsed, and the bytes of account data that took: tests prove cost by count, not by time.
    [[nodiscard]] auto users_parsed() const noexcept -> std::uint64_t;
    [[nodiscard]] auto bytes_parsed() const noexcept -> std::uint64_t;
    // The entries and the memory they take.
    [[nodiscard]] auto size() const noexcept -> std::size_t;
    [[nodiscard]] auto memory() const noexcept -> std::size_t;

private:
    struct Entry final
    {
        std::string user_id{};
        database::AccountDataRevisions::Revision revision{};
        std::size_t max_user_rules{0U};
        std::size_t memory{0U};
        PushRecipientRules rules{};
    };
    using Entries = std::list<Entry>;

    auto erase(Entries::iterator entry) -> void;

    std::size_t m_capacity;
    std::size_t m_memory{0U};
    std::uint64_t m_users_parsed{0U};
    std::uint64_t m_bytes_parsed{0U};
    // The one used last is at the front.
    Entries m_entries{};
    std::unordered_map<std::string, Entries::iterator> m_by_user{};
    // What find() answers with when it keeps nothing.
    PushRecipientRules m_not_kept{};
};

} // namespace merovingian::homeserver
