// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/homeserver/PasswordResetAddress.hpp"

#include "merovingian/core/SecretBuffer.hpp"
#include "merovingian/crypto/ConstantTime.hpp"
#include "merovingian/homeserver/PasswordReset.hpp"

#include <algorithm>
#include <cstddef>
#include <iterator>

namespace merovingian::homeserver
{

namespace
{

    // Zero when the wall clock has gone back since `then_ms`: the mail or code then counts as fresh.
    [[nodiscard]] auto elapsed_ms(std::uint64_t then_ms, std::uint64_t now_ms) noexcept -> std::uint64_t
    {
        return now_ms > then_ms ? now_ms - then_ms : 0U;
    }

    auto wipe_code(PasswordResetMail& mail) noexcept -> void
    {
        core::secure_zero(mail.code);
        mail.code.clear();
    }

    [[nodiscard]] auto guesses_of(PasswordResetMail const& mail, std::string const& client_key) -> std::uint32_t
    {
        auto const found = mail.wrong_guesses_by_client.find(client_key);
        return found == mail.wrong_guesses_by_client.end() ? 0U : found->second;
    }

} // namespace

auto PasswordResetAddress::forget_expired(std::uint64_t now_ms) -> void
{
    for (auto& mail : mails)
    {
        if (!mail.code.empty() && elapsed_ms(mail.sent_at_ms, now_ms) >= password_reset_code_ttl_ms)
        {
            wipe_code(mail);
            mail.wrong_guesses_by_client.clear();
        }
    }
    std::erase_if(mails, [now_ms](PasswordResetMail const& mail) {
        return elapsed_ms(mail.sent_at_ms, now_ms) >= password_reset_address_window_ms;
    });
}

auto PasswordResetAddress::may_mail(std::uint64_t now_ms, std::string_view client_key) const -> bool
{
    auto in_window = std::size_t{0U};
    auto by_client = std::size_t{0U};
    auto since_last = password_reset_address_window_ms;
    auto since_attempt = password_reset_address_window_ms;
    for (auto const& mail : mails)
    {
        auto const elapsed = elapsed_ms(mail.sent_at_ms, now_ms);
        if (elapsed >= password_reset_address_window_ms)
        {
            continue;
        }
        since_attempt = std::min(since_attempt, elapsed);
        if (mail.never_left())
        {
            continue;
        }
        ++in_window;
        by_client += mail.requested_by == client_key ? 1U : 0U;
        since_last = std::min(since_last, elapsed);
    }
    return since_attempt >= password_reset_address_interval_ms &&
           (in_window < password_reset_mail_burst || since_last >= password_reset_mail_spacing_ms) &&
           in_window < password_reset_address_daily_cap && by_client < password_reset_mails_per_client;
}

auto PasswordResetAddress::add(PasswordResetMail mail, std::uint64_t now_ms) -> void
{
    forget_expired(now_ms);
    std::erase_if(mails, [&mail](PasswordResetMail& earlier) {
        if (!earlier.never_left())
        {
            return false;
        }
        mail.wrong_guesses += earlier.wrong_guesses;
        for (auto const& [client, guesses] : earlier.wrong_guesses_by_client)
        {
            mail.wrong_guesses_by_client[client] += guesses;
        }
        wipe_code(earlier);
        return true;
    });
    mails.push_back(std::move(mail));
}

auto PasswordResetAddress::accept(std::string_view typed, std::string_view client_key, std::uint64_t now_ms)
    -> std::optional<std::string>
{
    forget_expired(now_ms);
    auto const client = std::string{client_key};
    auto const dummy = std::string(password_reset_token_length, '-');
    auto const may_judge = [&client](PasswordResetMail const& mail) {
        return !mail.code.empty() && mail.wrong_guesses < password_reset_max_guesses_per_code &&
               guesses_of(mail, client) < password_reset_max_guesses_per_client;
    };
    auto proved = mails.end();
    for (auto slot = std::size_t{0U}; slot < password_reset_address_daily_cap; ++slot)
    {
        auto const mail =
            slot < mails.size() ? std::next(mails.begin(), static_cast<std::ptrdiff_t>(slot)) : mails.end();
        auto const judged = mail != mails.end() && may_judge(*mail);
        auto const equal = crypto::constant_time_equal_variable_length(typed, judged ? mail->code : dummy);
        if (equal && judged)
        {
            proved = mail;
        }
    }
    if (proved != mails.end())
    {
        wipe_code(*proved);
        proved->wrong_guesses_by_client.clear();
        return proved->user_id;
    }
    for (auto& mail : mails)
    {
        if (may_judge(mail))
        {
            ++mail.wrong_guesses;
            ++mail.wrong_guesses_by_client[client];
        }
    }
    return std::nullopt;
}

} // namespace merovingian::homeserver
