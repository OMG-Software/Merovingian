// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/homeserver/PasswordResetMailFate.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>

namespace merovingian::homeserver
{

// One reset mail this server queued for an address (ADR-0973), kept for a day because the pace of the mails is read
// from it. In memory only.
struct PasswordResetMail final
{
    // The code the mail carries. Empty, and wiped, once it is used, or when the record is next looked at after
    // password_reset_code_ttl_ms.
    std::string code{};
    // The account that held the address when the mail was queued: a correct code names it.
    std::string user_id{};
    // The rate-limit client key of the request that caused the mail.
    std::string requested_by{};
    std::uint64_t sent_at_ms{0U};
    // Wrong codes judged against this one, in all and by the client key that sent them. Both are capped, so the map
    // holds at most password_reset_max_guesses_per_code entries.
    std::uint32_t wrong_guesses{0U};
    std::unordered_map<std::string, std::uint32_t> wrong_guesses_by_client{};
    // Shared with the task that sends the mail, which cannot reach the runtime. Null for a mail that counts as sent.
    std::shared_ptr<PasswordResetMailFate const> fate{}; // SHARED_PTR: reviewed — the task may outlive the record

    // False while the send is running, and when nobody can tell.
    [[nodiscard]] auto never_left() const noexcept -> bool
    {
        return fate != nullptr && fate->never_left.load(std::memory_order_relaxed);
    }
};

} // namespace merovingian::homeserver
