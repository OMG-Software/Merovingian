// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/PasswordReset.hpp"
#include "merovingian/homeserver/PasswordResetAddress.hpp"

#include <catch2/catch_test_macros.hpp>
#include <sodium.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace
{

namespace hs = merovingian::homeserver;

constexpr auto start_ms = std::uint64_t{1'800'000'000'000U};
constexpr auto minute_ms = std::uint64_t{60'000U};
constexpr auto day_ms = std::uint64_t{86'400'000U};

[[nodiscard]] auto mail(std::string code, std::uint64_t sent_at_ms, std::string client = "owner")
    -> hs::PasswordResetMail
{
    auto made = hs::PasswordResetMail{};
    made.code = std::move(code);
    made.user_id = "@alice:example.org";
    made.requested_by = std::move(client);
    made.sent_at_ms = sent_at_ms;
    return made;
}

// A mail the relay was never handed.
[[nodiscard]] auto lost_mail(std::string code, std::uint64_t sent_at_ms, std::string client) -> hs::PasswordResetMail
{
    auto made = mail(std::move(code), sent_at_ms, std::move(client));
    auto fate = std::make_shared<hs::PasswordResetMailFate>();
    fate->never_left.store(true);
    made.fate = std::move(fate);
    return made;
}

} // namespace

SCENARIO("The reset mails of a day are paced", "[homeserver][password-reset][security]")
{
    GIVEN("an address that strangers, a new client each time, ask to mail every minute for ten days")
    {
        auto address = hs::PasswordResetAddress{};
        auto sent = std::vector<std::uint64_t>{};

        WHEN("every allowed mail goes out")
        {
            for (auto now = start_ms; now < start_ms + 10U * day_ms; now += minute_ms)
            {
                address.forget_expired(now);
                if (address.may_mail(now, "client-" + std::to_string(now)))
                {
                    address.mails.push_back(mail("AAAAAAAA", now, "client-" + std::to_string(now)));
                    sent.push_back(now);
                }
            }

            THEN("no day has more than the cap, and there is never a longer wait than the spacing")
            {
                auto longest_wait = std::uint64_t{0U};
                for (auto index = std::size_t{0U}; index < sent.size(); ++index)
                {
                    auto const in_day = std::ranges::count_if(sent, [&](std::uint64_t other) {
                        return other >= sent[index] && other - sent[index] < day_ms;
                    });
                    REQUIRE(in_day <= static_cast<std::ptrdiff_t>(hs::password_reset_address_daily_cap));
                    if (index > 0U)
                    {
                        longest_wait = std::max(longest_wait, sent[index] - sent[index - 1U]);
                    }
                }
                REQUIRE(longest_wait == hs::password_reset_mail_spacing_ms);
                REQUIRE(sent[hs::password_reset_mail_burst - 1U] - sent[0] ==
                        (hs::password_reset_mail_burst - 1U) * minute_ms);
            }
        }
    }

    GIVEN("an address mailed as often as one client may cause it")
    {
        auto address = hs::PasswordResetAddress{};
        for (auto index = std::uint64_t{0U}; index < hs::password_reset_mails_per_client; ++index)
        {
            address.mails.push_back(mail("AAAAAAAA", start_ms + index * minute_ms, "stranger"));
        }
        auto const now = start_ms + 10U * minute_ms;

        WHEN("that client and another one ask")
        {
            auto const same = address.may_mail(now, "stranger");
            auto const other = address.may_mail(now, "owner");

            THEN("only the other one is mailed")
            {
                REQUIRE_FALSE(same);
                REQUIRE(other);
            }
        }

        WHEN("the clock goes back an hour")
        {
            THEN("the last mail counts as just sent, and nothing wraps around")
            {
                REQUIRE_FALSE(address.may_mail(start_ms - 60U * minute_ms, "owner"));
            }
        }
    }
}

SCENARIO("A mailed reset code is good for its lifetime, once, and against a capped number of guesses",
         "[homeserver][password-reset][security]")
{
    GIVEN("an address with two codes mailed a minute apart")
    {
        REQUIRE(sodium_init() >= 0);
        auto address = hs::PasswordResetAddress{};
        address.mails = {mail("AAAAAAAA", start_ms), mail("BBBBBBBB", start_ms + minute_ms)};
        auto const now = start_ms + 2U * minute_ms;

        WHEN("the older code is typed, twice")
        {
            auto const first = address.accept("AAAAAAAA", "owner", now);
            auto const second = address.accept("AAAAAAAA", "owner", now);

            THEN("it names the account once, and the newer code stays good")
            {
                REQUIRE(first == std::optional<std::string>{"@alice:example.org"});
                REQUIRE_FALSE(second.has_value());
                REQUIRE(address.accept("BBBBBBBB", "owner", now).has_value());
            }
        }

        WHEN("the older code has reached its lifetime and gone past it")
        {
            auto at_the_end = address;
            THEN("it is good until its lifetime is over and is then wiped")
            {
                REQUIRE(
                    at_the_end.accept("AAAAAAAA", "owner", start_ms + hs::password_reset_code_ttl_ms - 1U).has_value());
                REQUIRE_FALSE(
                    address.accept("AAAAAAAA", "owner", start_ms + hs::password_reset_code_ttl_ms).has_value());
                REQUIRE(address.mails.front().code.empty());
                REQUIRE(address.mails.size() == 2U);
            }
        }

        WHEN("one client has made its share of wrong guesses")
        {
            for (auto guess = std::uint32_t{0U}; guess < hs::password_reset_max_guesses_per_client; ++guess)
            {
                REQUIRE_FALSE(address.accept("ZZZZZZZZ", "stranger", now).has_value());
            }

            THEN("the right code no longer helps that client, and still helps the owner")
            {
                REQUIRE_FALSE(address.accept("BBBBBBBB", "stranger", now).has_value());
                REQUIRE(address.accept("BBBBBBBB", "owner", now).has_value());
            }
        }

        WHEN("many clients together have made every guess a code allows")
        {
            for (auto guess = std::uint32_t{0U}; guess < hs::password_reset_max_guesses_per_code + 100U; ++guess)
            {
                std::ignore = address.accept("ZZZZZZZZ", "client-" + std::to_string(guess), now);
            }

            THEN("the code is not compared with again, and the record has stopped growing")
            {
                REQUIRE_FALSE(address.accept("BBBBBBBB", "owner", now).has_value());
                REQUIRE(address.mails.back().wrong_guesses == hs::password_reset_max_guesses_per_code);
                REQUIRE(address.mails.back().wrong_guesses_by_client.size() == hs::password_reset_max_guesses_per_code);
            }
        }
    }

    GIVEN("an address that was never mailed")
    {
        REQUIRE(sodium_init() >= 0);
        auto address = hs::PasswordResetAddress{};

        WHEN("the placeholder, an empty text and a code are typed")
        {
            THEN("none is accepted and nothing is recorded")
            {
                for (auto const* typed : {"--------", "", "AAAAAAAA"})
                {
                    REQUIRE_FALSE(address.accept(typed, "owner", start_ms).has_value());
                }
                REQUIRE(address.mails.empty());
            }
        }
    }
}

SCENARIO("A stranger leaves an owner who was mailed that day a mail", "[homeserver][password-reset][security]")
{
    GIVEN("an address its owner was mailed at in the morning, and a stranger who then causes every mail one client may")
    {
        auto address = hs::PasswordResetAddress{};
        address.add(mail("AAAAAAAA", start_ms, "owner"), start_ms);
        auto now = start_ms + 180U * minute_ms;
        auto by_stranger = std::size_t{0U};
        for (auto minute = 0; minute < 60; ++minute, now += minute_ms)
        {
            if (address.may_mail(now, "stranger"))
            {
                address.add(mail("BBBBBBBB", now, "stranger"), now);
                ++by_stranger;
            }
        }

        WHEN("the owner asks")
        {
            THEN("the owner is mailed at once")
            {
                REQUIRE(by_stranger == hs::password_reset_mails_per_client);
                REQUIRE(address.may_mail(now, "owner"));
            }
        }
    }
}

SCENARIO("A reset mail that never left the server takes no place of the day's",
         "[homeserver][password-reset][security]")
{
    GIVEN("an address, and a relay that has been down for an hour of requests")
    {
        REQUIRE(sodium_init() >= 0);
        auto address = hs::PasswordResetAddress{};
        auto now = start_ms;
        for (auto minute = 0; minute < 60; ++minute, now += minute_ms)
        {
            REQUIRE(address.may_mail(now, "owner"));
            address.add(lost_mail("AAAAAAAA", now, "owner"), now);
            REQUIRE_FALSE(address.may_mail(now + minute_ms - 1U, "owner"));
            REQUIRE(address.mails.size() == 1U);
        }

        WHEN("the relay is up again and the owner asks")
        {
            auto const allowed = address.may_mail(now, "owner");
            address.add(mail("BBBBBBBB", now, "owner"), now);

            THEN("the mail goes out, and only its code is good")
            {
                REQUIRE(allowed);
                REQUIRE_FALSE(address.accept("AAAAAAAA", "owner", now).has_value());
                REQUIRE(address.accept("BBBBBBBB", "owner", now).has_value());
            }
        }

        WHEN("wrong codes are typed between the lost mails")
        {
            for (auto guess = std::uint32_t{0U}; guess < hs::password_reset_max_guesses_per_client; ++guess)
            {
                REQUIRE_FALSE(address.accept("ZZZZZZZZ", "stranger", now).has_value());
            }
            address.add(lost_mail("CCCCCCCC", now, "owner"), now);
            address.add(mail("BBBBBBBB", now + minute_ms, "owner"), now + minute_ms);

            THEN("they count against the mail that comes after, so a relay that is down gives nobody more guesses")
            {
                REQUIRE(address.mails.size() == 1U);
                REQUIRE(address.mails.front().wrong_guesses == hs::password_reset_max_guesses_per_client);
                REQUIRE_FALSE(address.accept("BBBBBBBB", "stranger", now + minute_ms).has_value());
                REQUIRE(address.accept("BBBBBBBB", "owner", now + minute_ms).has_value());
            }
        }
    }
}
