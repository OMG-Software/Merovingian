// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/homeserver/PasswordResetMail.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace merovingian::homeserver
{

// What this server mailed to one address in the last day (ADR-0973). The codes are here and in no session, so nothing a
// caller does to a session takes one from the owner of the address. Only an address with an account has a record, and
// nothing in it ever changes an answer to a wrong code: a caller must not learn that a record exists (ADR-0481).
// Guarded by the runtime mutex.
struct PasswordResetAddress final
{
    std::string address{};
    // Oldest first.
    std::vector<PasswordResetMail> mails{};

    // Wipes the codes that are too old to use and drops the mails that no longer count towards the pace.
    auto forget_expired(std::uint64_t now_ms) -> void;

    // Whether another mail may go to the address now, asked for by `client_key`: a minute after the last one, at most
    // password_reset_mails_per_client of a day for one client, at most password_reset_mail_burst before the mails are
    // password_reset_mail_spacing_ms apart, and password_reset_address_daily_cap in a day. A mail that never left this
    // server counts for the minute only.
    [[nodiscard]] auto may_mail(std::uint64_t now_ms, std::string_view client_key) const -> bool;

    // Adds a mail that may_mail allowed. It takes the place of those that never left, and the wrong guesses made at
    // their codes count against its own: so the record stays within password_reset_address_daily_cap mails, and a relay
    // that is down gives nobody more guesses.
    auto add(PasswordResetMail mail, std::uint64_t now_ms) -> void;

    // The account a code typed by `client_key` proves the address for, or nullopt for a wrong one. A correct code is
    // spent. A wrong one counts against every code that is still good; a code that has had its share of guesses, from
    // this client or from all, is no longer compared with. The same number of comparisons runs whatever is stored.
    [[nodiscard]] auto accept(std::string_view typed, std::string_view client_key, std::uint64_t now_ms)
        -> std::optional<std::string>;
};

} // namespace merovingian::homeserver
