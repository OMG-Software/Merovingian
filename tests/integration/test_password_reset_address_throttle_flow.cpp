// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "../support/InMemoryDatabaseConfig.hpp"

// C17 (ADR-0685): the password reset mail for an address is throttled across sessions, so a caller who names the
// address cannot take the only send slot of each minute and leave its owner a session with no usable code. The
// address keeps the codes mailed to it, every session of it judges a typed code against them, and a day's mail to one
// address is capped and paced (ADR-0973).
//
// Spec: Matrix Client-Server API v1.19, "POST /account/password/email/requestToken" and "POST /account/password"
// (`m.login.email.identity`). ../../docs/matrix-v1.19-spec/client-server-api.md

#include "../support/ConsoleLogCapture.hpp"
#include "../support/JsonTestSupport.hpp"
#include "../support/MasterKey.hpp"
#include "../support/RegistrationToken.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/PersistentThreePidBinding.hpp"
#include "merovingian/homeserver/AuthService.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/LocalUser.hpp"
#include "merovingian/homeserver/PasswordReset.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <sodium.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <future>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace
{

using namespace merovingian::tests;
namespace hs = merovingian::homeserver;

constexpr auto address = "alice@example.net";
constexpr auto submit_path = "/_matrix/client/unstable/org.merovingian/account/password/email/submitToken";

[[nodiscard]] auto make_config() -> merovingian::config::Config
{
    auto security = merovingian::config::SecurityConfig{};
    security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
    merovingian::tests::enable_token_registration(security);
    return {
        merovingian::config::ServerConfig{},
        merovingian::config::ListenersConfig{},
        merovingian::tests::in_memory_database_config(),
        security,
        merovingian::config::ClientRateLimitsConfig{},
        merovingian::config::LogModulesConfig{},
    };
}

// A relay nothing listens on: the code is queued for it and the send fails in the background; the tests read the code
// from the record of the address. `request_token` makes the mails count as sent all the same, unless told otherwise.
auto prepare(hs::ClientServerRuntime& runtime) -> void
{
    auto& email = runtime.homeserver.config.server().email;
    email.smtp_url = "smtp://127.0.0.1:1";
    email.require_tls = false;
    email.from = "matrix@example.org";
    REQUIRE(
        hs::handle_client_server_request(runtime, {"POST",
                                                   "/_matrix/client/v3/register",
                                                   {},
                                                   merovingian::tests::registration_json("alice", "CorrectHorse7!")})
            .response.status == 200U);
    auto binding = merovingian::database::PersistentThreePidBinding{};
    binding.user_id = "@alice:example.org";
    binding.medium = "email";
    binding.address = address;
    binding.added_at_ms = 1700000000000U;
    binding.validated_at_ms = 1700000000000U;
    REQUIRE(merovingian::database::store_account_threepid(runtime.homeserver.database.persistent_store, binding));
}

[[nodiscard]] auto request_token(hs::ClientServerRuntime& runtime, std::string const& secret, int attempt,
                                 std::string const& client = {}, std::string const& mailbox = address,
                                 bool relay_takes_mails = true) -> hs::DispatchResult
{
    auto request = hs::LocalHttpRequest{"POST",
                                        "/_matrix/client/v3/account/password/email/requestToken",
                                        {},
                                        R"({"client_secret":")" + secret + R"(","email":")" + mailbox +
                                            R"(","send_attempt":)" + std::to_string(attempt) + "}"};
    request.remote_addr = client;
    auto answer = hs::handle_client_server_request(runtime, request);
    if (relay_takes_mails)
    {
        for (auto& [hash, record] : runtime.password_reset_addresses)
        {
            for (auto& mail : record.mails)
            {
                mail.fate = nullptr;
            }
        }
    }
    return answer;
}

// The mails sent to the address in the last day (ADR-0973), oldest first. It is the only address these tests mail.
[[nodiscard]] auto mails(hs::ClientServerRuntime& runtime) -> std::vector<hs::PasswordResetMail>&
{
    REQUIRE(runtime.password_reset_addresses.size() == 1U);
    auto& record = runtime.password_reset_addresses.begin()->second;
    REQUIRE(record.address == address);
    return record.mails;
}

[[nodiscard]] auto session_of(hs::ClientServerRuntime& runtime, std::string const& secret)
    -> hs::RegistrationValidationSession&
{
    auto const found = std::ranges::find_if(runtime.registration_validation_sessions, [&secret](auto const& session) {
        return session.client_secret == secret;
    });
    REQUIRE(found != runtime.registration_validation_sessions.end());
    return *found;
}

[[nodiscard]] auto submit(hs::ClientServerRuntime& runtime, std::string const& secret, std::string const& code,
                          std::string const& client = {}) -> hs::LocalHttpResponse
{
    auto const sid = session_of(runtime, secret).sid;
    auto request = hs::LocalHttpRequest{"POST",
                                        submit_path,
                                        {},
                                        R"({"sid":")" + sid + R"(","client_secret":")" + secret + R"(","token":")" +
                                            code + R"("})"};
    request.remote_addr = client;
    return hs::handle_client_server_request(runtime, request).response;
}

[[nodiscard]] auto reset_password(hs::ClientServerRuntime& runtime, std::string const& secret) -> hs::LocalHttpResponse
{
    auto const sid = session_of(runtime, secret).sid;
    return hs::handle_client_server_request(
               runtime,
               {"POST",
                "/_matrix/client/v3/account/password",
                {},
                R"({"new_password":"BrandNewHorse9!","auth":{"type":"m.login.email.identity","threepid_creds":{"sid":")" +
                    sid + R"(","client_secret":")" + secret + R"("}}})"})
        .response;
}

// Moves every mail to the address back in time, as if `elapsed_ms` had gone by.
auto let_time_pass(hs::ClientServerRuntime& runtime, std::uint64_t elapsed_ms) -> void
{
    for (auto& mail : mails(runtime))
    {
        mail.sent_at_ms -= elapsed_ms;
    }
}

auto let_a_minute_pass(hs::ClientServerRuntime& runtime) -> void
{
    let_time_pass(runtime, hs::password_reset_address_interval_ms + 1000U);
}

// Waits until every reset mail this runtime started has ended. Each send runs in the background and holds one of
// password_reset_max_sends_in_flight slots until it does; a request made while all are held mails nothing and leaves
// its session without a code. A loop of requests faster than the sends end would race that cap.
[[nodiscard]] auto reset_sends_drained(hs::ClientServerRuntime& runtime) -> bool
{
    auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds{30};
    while (runtime.homeserver.password_reset_sends_in_flight_.load() != 0U)
    {
        if (std::chrono::steady_clock::now() >= deadline)
        {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    return true;
}

} // namespace

SCENARIO("A session the throttle gave no code uses the code mailed to the address",
         "[password-reset][c17][integration]")
{
    GIVEN("an account with an address, a caller who named it first and its owner who asked second")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = hs::start_client_server(make_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        prepare(runtime);
        REQUIRE(request_token(runtime, "attacker-secret", 1).response.status == 200U);
        REQUIRE(request_token(runtime, "owner-secret", 1).response.status == 200U);
        // The owner's own request mailed nothing.
        REQUIRE(mails(runtime).size() == 1U);

        WHEN("the caller asks again after the interval, mailing a fresh code, and the owner types it")
        {
            let_a_minute_pass(runtime);
            REQUIRE(request_token(runtime, "attacker-secret", 2).response.status == 200U);
            REQUIRE(mails(runtime).size() == 2U);
            auto const mailed = mails(runtime).back().code;
            REQUIRE_FALSE(mailed.empty());
            auto const owner_submit = submit(runtime, "owner-secret", mailed);

            THEN("the owner's session validates and resets the password, and the caller's session does not")
            {
                REQUIRE(owner_submit.status == 200U);
                REQUIRE(reset_password(runtime, "attacker-secret").status == 401U);
                REQUIRE(reset_password(runtime, "owner-secret").status == 200U);
            }
            THEN("the code is spent: the address does not hold it any more and no other session can use it")
            {
                REQUIRE(mails(runtime).back().code.empty());
                REQUIRE(submit(runtime, "attacker-secret", mailed).status == 400U);
                REQUIRE(session_of(runtime, "attacker-secret").validated_at_ms == 0U);
            }
        }

        WHEN("the caller's own session submits a wrong code")
        {
            let_a_minute_pass(runtime);
            REQUIRE(request_token(runtime, "attacker-secret", 2).response.status == 200U);
            auto const refused = submit(runtime, "attacker-secret", "AAAAAAAA");

            THEN("it is refused and the session is not validated")
            {
                REQUIRE(refused.status == 400U);
                REQUIRE(session_of(runtime, "attacker-secret").validated_at_ms == 0U);
            }
        }
    }
}

SCENARIO("A day's reset mail to one address is capped", "[password-reset][c17][integration]")
{
    GIVEN("an account with an address that has been mailed the daily cap")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = hs::start_client_server(make_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        prepare(runtime);
        for (auto attempt = 1; attempt <= static_cast<int>(hs::password_reset_address_daily_cap); ++attempt)
        {
            if (attempt > 1)
            {
                // The day's first mails may go a minute apart, the later ones at the spacing of ADR-0973.
                let_time_pass(runtime, attempt <= static_cast<int>(hs::password_reset_mail_burst)
                                           ? hs::password_reset_address_interval_ms
                                           : hs::password_reset_mail_spacing_ms);
            }
            REQUIRE(reset_sends_drained(runtime));
            // Each from a client of its own: one client causes only three.
            REQUIRE(
                request_token(runtime, "caller", attempt, "198.51.100." + std::to_string(attempt)).response.status ==
                200U);
            REQUIRE(mails(runtime).size() == static_cast<std::size_t>(attempt));
            REQUIRE_FALSE(mails(runtime).back().code.empty());
        }
        auto const last_code = mails(runtime).back().code;

        WHEN("another request would mail it again")
        {
            let_a_minute_pass(runtime);
            REQUIRE(reset_sends_drained(runtime));
            auto const answered = request_token(runtime, "caller", 100, "198.51.100.100");

            THEN("it is answered alike, nothing is mailed and the last code still validates")
            {
                REQUIRE(answered.response.status == 200U);
                REQUIRE(mails(runtime).size() == hs::password_reset_address_daily_cap);
                REQUIRE(mails(runtime).back().code == last_code);
                REQUIRE(submit(runtime, "caller", last_code).status == 200U);
            }
        }
    }
}

// Security audit run-1 (ADR-0973): the day's mails cannot be spent in one go, so a stranger never leaves the owner
// without a code until the next day.
SCENARIO("A stranger who asks all the time cannot spend the day's reset mail of an address",
         "[password-reset][security][integration][reset-pace]")
{
    GIVEN("an account with an address, and a stranger who asks for a mail to it every minute")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = hs::start_client_server(make_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        prepare(runtime);
        auto const ask_every_minute = [&runtime](int minutes, bool as_one_client) {
            for (auto minute = 1; minute <= minutes; ++minute)
            {
                REQUIRE(reset_sends_drained(runtime));
                auto const client = std::string{"198.51.100."} + std::to_string(as_one_client ? 1 : minute);
                REQUIRE(request_token(runtime, "stranger", minute, client).response.status == 200U);
                let_a_minute_pass(runtime);
            }
        };

        WHEN("the stranger is one client and asks for a quarter of an hour, and then the owner asks")
        {
            ask_every_minute(15, true);
            REQUIRE(mails(runtime).size() == hs::password_reset_mails_per_client);
            REQUIRE(request_token(runtime, "owner", 1, "203.0.113.9").response.status == 200U);

            THEN("the owner is mailed a code at once, and it validates")
            {
                REQUIRE(mails(runtime).size() == hs::password_reset_mails_per_client + 1U);
                REQUIRE(submit(runtime, "owner", mails(runtime).back().code, "203.0.113.9").status == 200U);
            }
        }

        WHEN("the stranger is a new client each minute, and the owner asks after the spacing has gone by")
        {
            ask_every_minute(15, false);
            REQUIRE(mails(runtime).size() == hs::password_reset_mail_burst);
            let_time_pass(runtime, hs::password_reset_mail_spacing_ms);
            REQUIRE(request_token(runtime, "owner", 1, "203.0.113.9").response.status == 200U);

            THEN("the owner waits hours and not a day: a code is mailed, and it validates")
            {
                REQUIRE(mails(runtime).size() == hs::password_reset_mail_burst + 1U);
                REQUIRE(submit(runtime, "owner", mails(runtime).back().code, "203.0.113.9").status == 200U);
            }
        }

        WHEN("a code is typed after its lifetime")
        {
            REQUIRE(request_token(runtime, "owner", 1, "203.0.113.9").response.status == 200U);
            auto const code = mails(runtime).back().code;
            let_time_pass(runtime, hs::password_reset_code_ttl_ms + 1000U);
            auto const late = submit(runtime, "owner", code, "203.0.113.9");

            THEN("it is refused as a wrong code is, and it is wiped")
            {
                REQUIRE(late.status == 400U);
                REQUIRE(late.body.contains("M_TOKEN_INCORRECT"));
                REQUIRE(mails(runtime).back().code.empty());
            }
        }
    }
}

// ADR-0973 keeps an address and its codes for a day at most, also when nobody asks about that address again.
SCENARIO("The record of an address that was mailed a day ago is forgotten when another address is mailed",
         "[password-reset][security][integration][reset-pace]")
{
    GIVEN("two accounts with an address each, one of which was mailed a day ago")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = hs::start_client_server(make_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        prepare(runtime);
        auto const other = std::string{"bob@example.net"};
        REQUIRE(
            hs::handle_client_server_request(runtime, {"POST",
                                                       "/_matrix/client/v3/register",
                                                       {},
                                                       merovingian::tests::registration_json("bob", "CorrectHorse7!")})
                .response.status == 200U);
        auto binding = merovingian::database::PersistentThreePidBinding{};
        binding.user_id = "@bob:example.org";
        binding.medium = "email";
        binding.address = other;
        binding.added_at_ms = 1700000000000U;
        binding.validated_at_ms = 1700000000000U;
        REQUIRE(merovingian::database::store_account_threepid(runtime.homeserver.database.persistent_store, binding));
        REQUIRE(request_token(runtime, "owner", 1, "203.0.113.9").response.status == 200U);
        let_time_pass(runtime, hs::password_reset_address_window_ms + 1000U);
        REQUIRE(reset_sends_drained(runtime));

        WHEN("the other address is mailed within a minute of the last sweep")
        {
            REQUIRE(request_token(runtime, "bob-secret", 1, "203.0.113.10", other).response.status == 200U);

            THEN("both are held, as a sweep is made once a minute at most")
            {
                REQUIRE(runtime.password_reset_addresses.size() == 2U);
            }
        }
        WHEN("the other address is mailed later than that")
        {
            runtime.password_reset_swept_at_ms -= hs::password_reset_address_interval_ms;
            REQUIRE(request_token(runtime, "bob-secret", 1, "203.0.113.10", other).response.status == 200U);

            THEN("only the other one is held")
            {
                REQUIRE(runtime.password_reset_addresses.size() == 1U);
                REQUIRE(runtime.password_reset_addresses.begin()->second.address == other);
            }
        }
    }
}

SCENARIO("Reset mails that never left the server do not make the owner wait",
         "[password-reset][security][integration][reset-pace]")
{
    GIVEN("an account with an address, and a relay that nothing listens on")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = hs::start_client_server(make_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        prepare(runtime);

        WHEN("the owner asks more often than the day's mails would allow")
        {
            auto codes = std::vector<std::string>{};
            for (auto attempt = 1; attempt <= static_cast<int>(hs::password_reset_address_daily_cap) + 2; ++attempt)
            {
                REQUIRE(request_token(runtime, "owner", attempt, "203.0.113.9", address, false).response.status ==
                        200U);
                REQUIRE(reset_sends_drained(runtime));
                REQUIRE(mails(runtime).size() == 1U);
                REQUIRE(mails(runtime).front().never_left());
                codes.push_back(mails(runtime).front().code);
                let_a_minute_pass(runtime);
            }

            THEN("each request tried to send a new code")
            {
                std::ranges::sort(codes);
                REQUIRE(std::ranges::adjacent_find(codes) == codes.end());
            }
        }
        WHEN("the owner asks once")
        {
            auto const capture = ConsoleLogCapture{};
            auto const answer = request_token(runtime, "owner", 1, "203.0.113.9", address, false);
            auto const drained = reset_sends_drained(runtime);
            auto const log = capture.text();

            THEN("one warning tells why the send failed, and does not say that it threw")
            {
                REQUIRE(answer.response.status == 200U);
                REQUIRE(drained);
                REQUIRE(capture.has_line("WARNING", "password_reset.mail_failed"));
                REQUIRE_FALSE(log.contains("the send threw"));
                REQUIRE_FALSE(log.contains(address));
                REQUIRE_FALSE(log.contains(mails(runtime).front().code));
            }
        }
    }
}

// The send can throw after the relay was handed the message (building the outcome allocates), and the task cannot tell.
// So a send that threw keeps its place in the day's mails, which are an abuse control (ADR-0996), and is logged.
SCENARIO("A reset mail whose send throws is logged and still counts for its address",
         "[password-reset][security][integration][reset-pace]")
{
    GIVEN("an account with an address, and a send that throws an exception quoting the address")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = hs::start_client_server(make_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        prepare(runtime);
        runtime.homeserver.test_password_reset_send_hook = [] {
            throw std::runtime_error{std::string{"no memory for "} + address};
        };

        WHEN("the owner asks for a code")
        {
            auto const capture = ConsoleLogCapture{};
            auto const answer = request_token(runtime, "owner", 1, "203.0.113.9", address, false);
            auto const drained = reset_sends_drained(runtime);
            auto const log = capture.text();

            THEN("the request is answered as usual and the slot of the send is given back")
            {
                REQUIRE(answer.response.status == 200U);
                REQUIRE(drained);
            }
            THEN("one warning tells that the send threw, without the address, the code or the exception's message")
            {
                REQUIRE(drained);
                REQUIRE(capture.has_line("WARNING", "password_reset.mail_failed"));
                REQUIRE(log.contains("runtime_error"));
                REQUIRE_FALSE(log.contains("no memory for"));
                REQUIRE_FALSE(log.contains(address));
                REQUIRE_FALSE(log.contains(mails(runtime).front().code));
            }
            THEN("the mail is not taken for one that never left the server")
            {
                REQUIRE(drained);
                REQUIRE_FALSE(mails(runtime).front().never_left());
            }
            THEN("no exception is left in the task's future")
            {
                REQUIRE(drained);
                auto const lock = std::lock_guard{runtime.homeserver.orphan_futures_mutex_};
                REQUIRE(runtime.homeserver.orphan_futures_.size() == 1U);
                REQUIRE_NOTHROW(runtime.homeserver.orphan_futures_.front().get());
            }
        }
        WHEN("one client asks once more than its share of the day's mails")
        {
            for (auto attempt = 1; attempt <= static_cast<int>(hs::password_reset_mails_per_client) + 1; ++attempt)
            {
                REQUIRE(request_token(runtime, "owner", attempt, "203.0.113.9", address, false).response.status ==
                        200U);
                REQUIRE(reset_sends_drained(runtime));
                let_a_minute_pass(runtime);
            }

            THEN("the sends that threw used up the share")
            {
                REQUIRE(mails(runtime).size() == hs::password_reset_mails_per_client);
            }
        }
    }
    GIVEN("an account with an address, and a send that throws something that is not a standard exception")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = hs::start_client_server(make_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        prepare(runtime);
        runtime.homeserver.test_password_reset_send_hook = [] {
            throw 7;
        };

        WHEN("the owner asks for a code")
        {
            auto const capture = ConsoleLogCapture{};
            auto const answer = request_token(runtime, "owner", 1, "203.0.113.9", address, false);
            auto const drained = reset_sends_drained(runtime);

            THEN("it is logged and counted in the same way")
            {
                REQUIRE(answer.response.status == 200U);
                REQUIRE(drained);
                REQUIRE(capture.has_line("WARNING", "password_reset.mail_failed"));
                REQUIRE_FALSE(mails(runtime).front().never_left());
            }
        }
    }
}

SCENARIO("A locked account is sent no reset mail and gets no new password",
         "[password-reset][security][integration][account-lock]")
{
    GIVEN("an account with an address, and an administrator")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = hs::start_client_server(make_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        prepare(runtime);
        REQUIRE(hs::bootstrap_admin_user(runtime.homeserver, "admin", "CorrectHorse7!").ok);
        auto const moderate = [&runtime](bool suspended, bool locked) {
            REQUIRE(hs::set_local_user_moderation(runtime.homeserver, "@admin:example.org", "@alice:example.org",
                                                  suspended, locked, "moderation.test", "test")
                        .ok);
        };
        auto const password_hash = [&runtime] {
            auto const& users = runtime.homeserver.database.users;
            return std::ranges::find(users, std::string_view{"@alice:example.org"}, &hs::LocalUser::user_id)
                ->password_hash;
        };

        WHEN("the account is locked, suspended as well or not, and a reset is asked for")
        {
            auto const suspended = GENERATE(false, true);
            moderate(suspended, true);
            auto const locked = request_token(runtime, "owner", 1, "203.0.113.9");
            auto const unknown = request_token(runtime, "nobody", 1, "203.0.113.9", "nobody@example.net");

            THEN("no mail is sent, and the answer is the one an unknown address gets")
            {
                REQUIRE(runtime.password_reset_addresses.empty());
                REQUIRE(locked.response.status == 200U);
                REQUIRE(unknown.response.status == 200U);
                REQUIRE(locked.response.body.size() == unknown.response.body.size());
            }
        }

        WHEN("the account is locked after the code was typed")
        {
            REQUIRE(request_token(runtime, "owner", 1).response.status == 200U);
            REQUIRE(submit(runtime, "owner", mails(runtime).back().code).status == 200U);
            auto const before = password_hash();
            moderate(false, true);
            auto const refused = reset_password(runtime, "owner");

            THEN("the password stays as it was")
            {
                REQUIRE(refused.status == 403U);
                REQUIRE(password_hash() == before);
            }
        }

        WHEN("the account is only suspended")
        {
            moderate(true, false);
            REQUIRE(request_token(runtime, "owner", 1).response.status == 200U);
            REQUIRE(submit(runtime, "owner", mails(runtime).back().code).status == 200U);

            THEN("its owner may still set a new password")
            {
                REQUIRE(reset_password(runtime, "owner").status == 200U);
            }
        }
    }
}
