// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/homeserver/PasswordReset.hpp"

#include "merovingian/core/CurrentException.hpp"
#include "merovingian/core/SecretBuffer.hpp"
#include "merovingian/crypto/Random.hpp"
#include "merovingian/email/NotificationEmail.hpp"
#include "merovingian/email/PasswordResetEmail.hpp"
#include "merovingian/email/SmtpClient.hpp"
#include "merovingian/email/SmtpSendResult.hpp"
#include "merovingian/homeserver/EmailPush.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/observability/LogEventSeverity.hpp"
#include "merovingian/observability/SingleLog.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <exception>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace merovingian::homeserver
{

namespace
{

    auto log_reset(std::string_view event, std::string_view detail, observability::LogEventSeverity severity) -> void
    {
        observability::log_diagnostic("auth", event,
                                      {
                                          {"detail", std::string{detail}, false}
        },
                                      severity);
    }

    // Logs that a send ended without success, with the detail that `make_detail` builds. Lets nothing escape, as nobody
    // reads the future of the send task.
    template <typename MakeDetail>
    auto log_mail_failed(MakeDetail const& make_detail) noexcept -> void
    {
        try
        {
            log_reset("password_reset.mail_failed", std::invoke(make_detail), observability::LogEventSeverity::warning);
        }
        // NOLINTNEXTLINE(bugprone-empty-catch): nothing is left to do, and nothing may leave a noexcept function.
        catch (...)
        {
            // Best effort: building the detail and the line needs memory, which may be what the send lacked.
        }
    }

    // Sends the message, and returns nothing when the send threw. Then the log has the type of the exception and never
    // its message, which may quote the recipient.
    [[nodiscard]] auto send_or_log_exception(email::SmtpSettings const& settings, std::string_view recipient,
                                             std::string_view message, std::function<void()> const& test_hook) noexcept
        -> std::optional<email::SmtpSendOutcome>
    {
        try
        {
            auto outcome = email::send_smtp_message(settings, recipient, message);
            if (test_hook)
            {
                std::invoke(test_hook);
            }
            return outcome;
        }
        catch (...)
        {
            log_mail_failed([] {
                return std::string{"the send threw "} + core::current_exception_type_name();
            });
            return std::nullopt;
        }
    }

    // One slot of HomeserverRuntime::password_reset_sends_in_flight_. Released by the destructor, so every exit path
    // of a send (completion, an exception, a launch that never ran) gives the slot back.
    class SendPermit final
    {
    public:
        // Takes a slot, or leaves `counter` as it was and owns nothing when `cap` are already taken.
        static auto acquire(std::atomic<std::size_t>& counter, std::size_t cap) -> std::optional<SendPermit>
        {
            if (counter.fetch_add(1U) >= cap)
            {
                counter.fetch_sub(1U);
                return std::nullopt;
            }
            return SendPermit{counter};
        }
        SendPermit(SendPermit&& other) noexcept
            : m_counter{other.m_counter}
            , m_owns{std::exchange(other.m_owns, false)}
        {
        }
        SendPermit(SendPermit const&) = delete;
        auto operator=(SendPermit const&) -> SendPermit& = delete;
        auto operator=(SendPermit&&) -> SendPermit& = delete;
        ~SendPermit()
        {
            if (m_owns)
            {
                m_counter.fetch_sub(1U);
            }
        }

    private:
        explicit SendPermit(std::atomic<std::size_t>& counter)
            : m_counter{counter}
        {
        }
        std::atomic<std::size_t>& m_counter;
        bool m_owns{true};
    };

} // namespace

auto make_password_reset_token() -> std::optional<std::string>
{
    auto bytes = crypto::secure_random_bytes(password_reset_token_length);
    if (!bytes.has_value() || bytes->size() != password_reset_token_length)
    {
        return std::nullopt;
    }
    auto token = std::string{};
    token.reserve(password_reset_token_length);
    for (auto const byte : *bytes)
    {
        // 32 symbols: the low five bits of a uniform byte are uniform.
        token.push_back(password_reset_token_alphabet[byte & 0x1FU]);
    }
    return token;
}

auto normalize_password_reset_token(std::string_view typed) -> std::string
{
    auto normalized = std::string{typed};
    std::ranges::transform(normalized, normalized.begin(), [](char const c) {
        return static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    });
    return normalized;
}

auto send_password_reset_email(HomeserverRuntime& runtime, std::string recipient, std::string token)
    -> std::shared_ptr<PasswordResetMailFate const> // SHARED_PTR: reviewed — see PasswordResetMail::fate
{
    auto settings = email_smtp_settings(runtime);
    if (!settings.has_value())
    {
        return nullptr;
    }
    auto id = crypto::secure_random_hex(16U);
    if (!id.has_value())
    {
        return nullptr;
    }
    auto content = email::PasswordResetEmail{};
    content.from = settings->from;
    content.to = recipient;
    content.server_name = runtime.config.server().server_name;
    content.token = std::move(token);
    content.sent_at = std::chrono::system_clock::now();
    content.message_id_token = std::move(*id);
    auto message = email::build_password_reset_email(content);
    // The code is in the message now, and nowhere else the task can reach.
    core::secure_zero(std::as_writable_bytes(std::span{content.token.data(), content.token.size()}));
    if (!message.has_value())
    {
        log_reset("password_reset.mail_unbuildable", "message could not be built safely",
                  observability::LogEventSeverity::warning);
        return nullptr;
    }
    auto fate = std::make_shared<PasswordResetMailFate>();
    try
    {
        auto permit = SendPermit::acquire(runtime.password_reset_sends_in_flight_, password_reset_max_sends_in_flight);
        if (!permit.has_value())
        {
            log_reset("password_reset.mail_dropped", "too many sends in flight",
                      observability::LogEventSeverity::warning);
            return nullptr;
        }
        auto const orphan_lock = std::lock_guard{runtime.orphan_futures_mutex_};
        reap_completed_futures(runtime.orphan_futures_);
        // Reserve before launching, as dispatch_push_deliveries does: a failed allocation after the launch
        // would wait on the running task while this request owns runtime.mutex. (The permit is released by its
        // destructor if this throws.)
        runtime.orphan_futures_.reserve(runtime.orphan_futures_.size() + 1U);
        auto send = std::async(std::launch::async, [settings = std::move(*settings), recipient = std::move(recipient),
                                                    message = std::move(*message), permit = std::move(*permit), fate,
                                                    test_hook = runtime.test_password_reset_send_hook]() mutable {
            // The slot goes back when the send ends, not when the future's retained closure is destroyed.
            auto const completion = std::move(permit);
            auto const outcome = send_or_log_exception(settings, recipient, message, test_hook);
            if (!outcome.has_value())
            {
                // never_left stays as it is. The send can throw after the relay was handed the message (it allocates
                // to build the outcome), and nothing here can tell, so the mail counts: the limit is an abuse control
                // (ADR-0996).
                return;
            }
            if (outcome->result != email::SmtpSendResult::sent)
            {
                // Before the slot goes back: who sees the send ended also sees this.
                fate->never_left.store(!outcome->message_offered);
                log_mail_failed([&outcome] {
                    return std::string_view{outcome->detail};
                });
            }
        });
        runtime.orphan_futures_.push_back(std::move(send));
    }
    catch (std::exception const&)
    {
        log_reset("password_reset.mail_dropped", "could not start the send", observability::LogEventSeverity::warning);
        return nullptr;
    }
    return fate;
}

} // namespace merovingian::homeserver
