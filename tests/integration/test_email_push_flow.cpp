// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// +-------------------------------------------------------------------------+
// |              EMAIL PUSHERS — END-TO-END INTEGRATION TESTS               |
// |                                                                         |
// |  Spec: Matrix Client-Server API v1.19, POST /pushers/set — kind "email" |
// |  "makes a pusher that emails the user with unread notifications".       |
// |  URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3pushersset |
// |                                                                         |
// |  Drives a real message send through push rule evaluation, the email     |
// |  digest queue and the email job's SMTP session against a mock relay on  |
// |  a loopback socket (ADR-0219, ADR-0220). The job is called directly     |
// |  with a clock past the delay, as the push retry tests call theirs.      |
// +-------------------------------------------------------------------------+

#include "../support/TlsTestCertificate.hpp"
#include "../support/InMemoryDatabaseConfig.hpp"
#include "../support/JsonTestSupport.hpp"
#include "../support/MasterKey.hpp"
#include "../support/RegistrationToken.hpp"
#include "../support/TempDirectory.hpp"
#include "../support/TlsMockServer.hpp"
#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/DatabaseBackend.hpp"
#include "merovingian/config/DatabaseConfig.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/core/SocketHandle.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/PersistentThreePidBinding.hpp"
#include "merovingian/email/SmtpTestResolution.hpp"
#include "merovingian/email/SmtpClient.hpp"
#include "merovingian/homeserver/ClientServerClock.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/KeyServerCache.hpp"
#include "merovingian/homeserver/StopFlag.hpp"
#include "merovingian/homeserver/TlsConnection.hpp"
#include "merovingian/homeserver/TlsServerContext.hpp"
#include "merovingian/homeserver/TlsServerContextResult.hpp"
#include "merovingian/homeserver/EmailPush.hpp"
#include "merovingian/homeserver/Tls.hpp"
#include "merovingian/net/TcpAcceptor.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <openssl/ssl.h>
#include <poll.h>
#include <sqlite3.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace
{

using namespace merovingian::tests;
using merovingian::homeserver::ClientServerRuntime;

constexpr auto smtp_host = std::string_view{"smtp.localhost.test"};
constexpr auto alice_address = std::string_view{"alice@example.net"};
constexpr auto relay_from = std::string_view{"matrix@example.org"};

enum class RelayMode : std::uint8_t
{
    // smtps://: TLS from the first byte.
    implicit_tls,
    // smtp://, advertising and accepting STARTTLS.
    starttls,
    // smtp://, never offering STARTTLS: a relay that would take mail in cleartext.
    cleartext,
};

// What one SMTP session sent the relay.
struct SmtpSession final
{
    std::vector<std::string> commands{};
    std::string data{};
    bool tls{false};
    bool message_accepted{false};
};

// A relay on a real loopback socket. It serves sessions until destroyed and records each one;
// the serving thread makes no assertions (Catch2 is not thread-safe), tests read connections() and
// wait_for_sessions() from the main thread. Each session ends after QUIT, a closed connection, or
// five quiet seconds.
class MockSmtpRelay final
{
public:
    // `tls12_only_suites`, when given, pins the relay's TLS to version 1.2 and to that cipher list, at OpenSSL
    // security level 0, so it offers what a relay without TLS 1.3 would. It is applied before the serving thread
    // starts. The listener's context refuses everything below TLS 1.3, so the floor is lowered before the ceiling.
    explicit MockSmtpRelay(RelayMode mode, char const* tls12_only_suites = nullptr)
        : mode_{mode}
        , certificate_{tls_mock::write_test_tls_certificate(std::string{smtp_host})}
        , tls_{merovingian::homeserver::make_tls_server_context(certificate_.certificate_file,
                                                                certificate_.private_key_file)}
    {
        REQUIRE(tls_.ok());
        if (tls12_only_suites != nullptr && tls_.context.has_value())
        {
            auto& native = tls_.context->native_handle();
            SSL_CTX_set_security_level(&native, 0);
            REQUIRE(SSL_CTX_set_min_proto_version(&native, TLS1_2_VERSION) == 1);
            REQUIRE(SSL_CTX_set_max_proto_version(&native, TLS1_2_VERSION) == 1);
            REQUIRE(SSL_CTX_set_cipher_list(&native, tls12_only_suites) == 1);
        }
        REQUIRE(acceptor_.bind("127.0.0.1", 0U).ok);
        REQUIRE(acceptor_.bound_port() > 0U);
        thread_ = std::thread{[this] {
            serve();
        }};
    }

    ~MockSmtpRelay()
    {
        stop_.store(true);
        if (thread_.joinable())
        {
            thread_.join();
        }
    }

    MockSmtpRelay(MockSmtpRelay const&) = delete;
    auto operator=(MockSmtpRelay const&) -> MockSmtpRelay& = delete;
    MockSmtpRelay(MockSmtpRelay&&) = delete;
    auto operator=(MockSmtpRelay&&) -> MockSmtpRelay& = delete;

    // Points `runtime` at this relay. A TLS relay is named by its certificate's host and pinned to
    // loopback with the self-signed certificate trusted; the cleartext relay is named by its
    // loopback literal, which is the only cleartext relay config validation allows.
    auto install(ClientServerRuntime& runtime, bool with_credentials = false) const -> void
    {
        auto& email_config = runtime.homeserver.config.server().email;
        auto const port = std::to_string(acceptor_.bound_port());
        switch (mode_)
        {
        case RelayMode::implicit_tls:
            email_config.smtp_url = "smtps://" + std::string{smtp_host} + ":" + port;
            email_config.require_tls = true;
            break;
        case RelayMode::starttls:
            email_config.smtp_url = "smtp://" + std::string{smtp_host} + ":" + port;
            email_config.require_tls = true;
            break;
        case RelayMode::cleartext:
            email_config.smtp_url = "smtp://127.0.0.1:" + port;
            email_config.require_tls = false;
            break;
        }
        email_config.from = std::string{relay_from};
        email_config.connect_timeout_seconds = 5U;
        email_config.total_timeout_seconds = 10U;
        if (with_credentials)
        {
            email_config.username = "mailer";
            email_config.password_file = password_file();
        }
        runtime.homeserver.test_forced_smtp_resolution =
            merovingian::email::SmtpTestResolution{{"127.0.0.1"}, certificate_.certificate_pem};
    }

    // Connections accepted so far: for asserting that the relay was never contacted. Counted as
    // accept() returns, before the relay sends its greeting (or, for implicit TLS, completes the
    // handshake), and libcurl can finish nothing before then; so once the email job has returned,
    // every connection it made is counted. Recorded sessions are not enough for this: a session is
    // recorded only after QUIT, which can be after the job has returned.
    [[nodiscard]] auto connections() const noexcept -> std::size_t
    {
        return accepted_.load();
    }

    // The sessions recorded once at least `count` have been, or after ten seconds. A session is
    // recorded after the relay answers QUIT, and libcurl returns as soon as it reads that answer,
    // so the email job can finish before the serving thread records the session it just had.
    // Every assertion that a session happened goes through here.
    [[nodiscard]] auto wait_for_sessions(std::size_t count) const -> std::vector<SmtpSession>
    {
        auto lock = std::unique_lock<std::mutex>{mutex_};
        std::ignore = recorded_.wait_for(lock, std::chrono::seconds{10}, [this, count] {
            return sessions_.size() >= count;
        });
        return sessions_;
    }

    // Sessions in which a message was accepted (DATA ended with 250), once one session is recorded.
    [[nodiscard]] auto delivered() const -> std::vector<SmtpSession>
    {
        auto delivered = std::vector<SmtpSession>{};
        for (auto const& session : wait_for_sessions(1U))
        {
            if (session.message_accepted)
            {
                delivered.push_back(session);
            }
        }
        return delivered;
    }

private:
    // The SMTP AUTH password, in an owner-read-only file as the server requires of a secret file.
    [[nodiscard]] auto password_file() const -> std::string
    {
        auto const path = certificate_.directory / "smtp-password";
        if (!std::filesystem::exists(path))
        {
            auto stream = std::ofstream{path, std::ios::binary};
            stream << "hunter2-smtp\n";
            stream.close();
            std::filesystem::permissions(path, std::filesystem::perms::owner_read);
        }
        return path.string();
    }

    // Line I/O over the accepted socket, in cleartext until STARTTLS (or from the start for
    // implicit TLS) and through TLS after.
    class Channel final
    {
    public:
        explicit Channel(int fd) noexcept
            : fd_{fd}
        {
        }

        auto start_tls(merovingian::homeserver::TlsServerContext& context) -> bool
        {
            auto result = merovingian::homeserver::accept_tls_connection(context, fd_, 5000);
            if (!result.connection.has_value())
            {
                return false;
            }
            tls_.emplace(std::move(*result.connection));
            buffer_.clear();
            return true;
        }

        [[nodiscard]] auto tls() const noexcept -> bool
        {
            return tls_.has_value();
        }

        auto write(std::string_view text) -> void
        {
            if (tls_.has_value())
            {
                std::ignore = tls_->write(text);
                return;
            }
            std::ignore = ::send(fd_, text.data(), text.size(), MSG_NOSIGNAL);
        }

        // The next line without its CRLF, or nullopt when the peer closed or went quiet.
        [[nodiscard]] auto read_line() -> std::optional<std::string>
        {
            while (true)
            {
                auto const end = buffer_.find("\r\n");
                if (end != std::string::npos)
                {
                    auto line = buffer_.substr(0U, end);
                    buffer_.erase(0U, end + 2U);
                    return line;
                }
                auto chunk = std::array<char, 4096>{};
                auto received = std::ptrdiff_t{0};
                if (tls_.has_value())
                {
                    received = tls_->read(chunk.data(), chunk.size());
                }
                else
                {
                    auto entry = ::pollfd{fd_, POLLIN, 0};
                    if (::poll(&entry, 1U, 5000) <= 0)
                    {
                        return std::nullopt;
                    }
                    received = ::recv(fd_, chunk.data(), chunk.size(), 0);
                }
                if (received <= 0)
                {
                    return std::nullopt;
                }
                buffer_.append(chunk.data(), static_cast<std::size_t>(received));
            }
        }

    private:
        int fd_;
        std::optional<merovingian::homeserver::TlsConnection> tls_{};
        std::string buffer_{};
    };

    auto serve() noexcept -> void
    {
        while (!stop_.load())
        {
            auto const client_fd = tls_mock::accept_loopback(acceptor_, 50);
            if (client_fd < 0)
            {
                continue;
            }
            ++accepted_;
            auto const owned = merovingian::core::SocketHandle{client_fd};
            try
            {
                serve_session(client_fd);
            }
            catch (...)
            {
                // A session that could not be recorded is simply not recorded.
            }
        }
    }

    auto serve_session(int client_fd) -> void
    {
        auto session = SmtpSession{};
        auto channel = Channel{client_fd};
        auto const record = [this, &session]() {
            {
                auto const lock = std::lock_guard<std::mutex>{mutex_};
                sessions_.push_back(session);
            }
            recorded_.notify_all();
        };
        if (mode_ == RelayMode::implicit_tls && !channel.start_tls(*tls_.context))
        {
            record();
            return;
        }
        channel.write("220 " + std::string{smtp_host} + " ESMTP mock\r\n");
        while (auto line = channel.read_line())
        {
            session.commands.push_back(*line);
            auto const verb = line->substr(0U, line->find(' '));
            if (verb == "EHLO" || verb == "HELO")
            {
                if (mode_ == RelayMode::starttls && !channel.tls())
                {
                    channel.write("250-" + std::string{smtp_host} + "\r\n250 STARTTLS\r\n");
                }
                else if (channel.tls())
                {
                    channel.write("250-" + std::string{smtp_host} + "\r\n250 AUTH PLAIN\r\n");
                }
                else
                {
                    channel.write("250 " + std::string{smtp_host} + "\r\n");
                }
            }
            else if (verb == "STARTTLS")
            {
                if (mode_ != RelayMode::starttls || channel.tls())
                {
                    channel.write("454 TLS not available\r\n");
                    continue;
                }
                channel.write("220 ready to start TLS\r\n");
                if (!channel.start_tls(*tls_.context))
                {
                    break;
                }
            }
            else if (verb == "AUTH")
            {
                if (*line == "AUTH PLAIN")
                {
                    channel.write("334 \r\n");
                    auto credentials = channel.read_line();
                    if (!credentials.has_value())
                    {
                        break;
                    }
                    session.commands.push_back(*credentials);
                }
                channel.write("235 authenticated\r\n");
            }
            else if (verb == "DATA")
            {
                channel.write("354 end with <CRLF>.<CRLF>\r\n");
                while (auto data_line = channel.read_line())
                {
                    if (*data_line == ".")
                    {
                        session.message_accepted = true;
                        break;
                    }
                    session.data += *data_line + "\r\n";
                }
                channel.write("250 queued\r\n");
            }
            else if (verb == "QUIT")
            {
                channel.write("221 bye\r\n");
                break;
            }
            else
            {
                channel.write("250 ok\r\n");
            }
            session.tls = channel.tls();
        }
        session.tls = session.tls || channel.tls();
        record();
    }

    RelayMode mode_;
    tls_mock::TlsTestCertificate certificate_;
    merovingian::homeserver::TlsServerContextResult tls_;
    merovingian::net::TcpAcceptor acceptor_{};
    std::atomic<bool> stop_{false};
    std::atomic<std::size_t> accepted_{0U};
    mutable std::mutex mutex_{};
    mutable std::condition_variable recorded_{};
    std::vector<SmtpSession> sessions_{};
    std::thread thread_{};
};

// Builds of libcurl without SMTP exist: RHEL and its rebuilds link libcurl-minimal by default (no
// smtp or smtps). The server refuses to start with a relay its libcurl cannot speak (ADR-0220), so
// a scenario that needs a real SMTP session has nothing to test against one; it is skipped, with
// the reason, rather than passing or failing for the wrong reason.
[[nodiscard]] auto smtp_supported(RelayMode mode) noexcept -> bool
{
    return merovingian::email::smtp_protocol_available(mode == RelayMode::implicit_tls);
}

constexpr auto smtp_unsupported =
    "the linked libcurl was built without SMTP (e.g. RHEL's libcurl-minimal); the server refuses to start "
    "with a relay it cannot speak, so there is no SMTP session to test";

[[nodiscard]] auto email_test_config(merovingian::config::DatabaseConfig database =
                                         merovingian::tests::in_memory_database_config()) -> merovingian::config::Config
{
    auto security = merovingian::config::SecurityConfig{};
    // A runtime refuses to mint a signing secret it cannot encrypt at rest (0.12.5 audit,
    // finding 1), so every fixture needs a master key.
    security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
    merovingian::tests::enable_token_registration(security);
    return {
        merovingian::config::ServerConfig{},
        merovingian::config::ListenersConfig{},
        std::move(database),
        security,
        merovingian::config::ClientRateLimitsConfig{},
        merovingian::config::LogModulesConfig{},
    };
}

// A SQLite database file of its own, removed when the scenario ends.
class TemporarySqliteDatabase final
{
public:
    TemporarySqliteDatabase()
        : path_{merovingian::tests::temporary_directory() /
                ("merovingian-email-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) +
                 ".sqlite3")}
    {
    }

    ~TemporarySqliteDatabase()
    {
        for (auto const* suffix : {"", "-journal", "-wal", "-shm"})
        {
            auto ignored = std::error_code{};
            std::filesystem::remove(path_.string() + suffix, ignored);
        }
    }

    TemporarySqliteDatabase(TemporarySqliteDatabase const&) = delete;
    auto operator=(TemporarySqliteDatabase const&) -> TemporarySqliteDatabase& = delete;
    TemporarySqliteDatabase(TemporarySqliteDatabase&&) = delete;
    auto operator=(TemporarySqliteDatabase&&) -> TemporarySqliteDatabase& = delete;

    [[nodiscard]] auto path() const -> std::filesystem::path const&
    {
        return path_;
    }

    [[nodiscard]] auto config() const -> merovingian::config::DatabaseConfig
    {
        auto database = merovingian::config::DatabaseConfig{};
        database.backend = merovingian::config::DatabaseBackend::sqlite;
        database.sqlite_path = path_.string();
        return database;
    }

private:
    std::filesystem::path path_;
};

struct SqliteConnectionCloser final
{
    auto operator()(sqlite3* connection) const noexcept -> void
    {
        if (connection != nullptr)
        {
            std::ignore = sqlite3_close(connection);
        }
    }
};

// Makes every DELETE from one table of the server's database fail, from a second connection, so
// the server's own write aborts and rolls back as a failed commit would. clear() lifts it so a
// retry can succeed; the destructor lifts it too. (tests/support/SqliteInsertFault.hpp does the
// same for INSERT.)
class SqliteDeleteFault final
{
public:
    SqliteDeleteFault(std::filesystem::path const& path, std::string_view table)
        : drop_sql_{"DROP TRIGGER IF EXISTS email_test_delete_fault"}
    {
        auto* raw_connection = static_cast<sqlite3*>(nullptr);
        auto const status = sqlite3_open(path.string().c_str(), &raw_connection);
        connection_.reset(raw_connection);
        REQUIRE(status == SQLITE_OK);
        REQUIRE(execute("CREATE TRIGGER email_test_delete_fault BEFORE DELETE ON " + std::string{table} +
                        " BEGIN SELECT RAISE(ABORT, 'injected delete failure'); END"));
        active_ = true;
    }

    ~SqliteDeleteFault()
    {
        if (active_)
        {
            std::ignore = execute(drop_sql_);
        }
    }

    SqliteDeleteFault(SqliteDeleteFault const&) = delete;
    auto operator=(SqliteDeleteFault const&) -> SqliteDeleteFault& = delete;
    SqliteDeleteFault(SqliteDeleteFault&&) = delete;
    auto operator=(SqliteDeleteFault&&) -> SqliteDeleteFault& = delete;

    auto clear() -> void
    {
        REQUIRE(execute(drop_sql_));
        active_ = false;
    }

private:
    [[nodiscard]] auto execute(std::string const& sql) const -> bool
    {
        return sqlite3_exec(connection_.get(), sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK;
    }

    std::unique_ptr<sqlite3, SqliteConnectionCloser> connection_{};
    std::string drop_sql_{};
    bool active_{false};
};

[[nodiscard]] auto register_and_login(ClientServerRuntime& runtime, std::string const& localpart) -> std::string
{
    auto const reg = merovingian::homeserver::handle_client_server_request(
        runtime, {"POST", "/_matrix/client/v3/register", {}, registration_json(localpart, "CorrectHorse7!")});
    REQUIRE(reg.response.status == 200U);
    auto const login = merovingian::homeserver::handle_client_server_request(
        runtime, {"POST",
                  "/_matrix/client/v3/login",
                  {},
                  std::string{R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@)"} + localpart +
                      R"(:example.org"},"password":"CorrectHorse7!","device_id":")" + localpart + R"(_DEV"})"});
    REQUIRE(login.response.status == 200U);
    auto const body = parse_object(login.response.body);
    auto const* token = string_member(body, "access_token");
    REQUIRE(token != nullptr);
    return *token;
}

// Alice and Bob in a two-member room; Alice holds alice@example.net as a 3PID and has an email
// pusher for it.
struct EmailFixture final
{
    std::string alice{};
    std::string bob{};
    std::string room_id{};
};

[[nodiscard]] auto alice_with_email_pusher(ClientServerRuntime& runtime) -> EmailFixture
{
    auto fixture = EmailFixture{};
    fixture.alice = register_and_login(runtime, "alice");
    fixture.bob = register_and_login(runtime, "bob");
    auto const create = merovingian::homeserver::handle_client_server_request(
        runtime, {"POST", "/_matrix/client/v3/createRoom", fixture.alice,
                  R"({"preset":"private_chat","invite":["@bob:example.org"]})"});
    REQUIRE(create.response.status == 200U);
    auto const create_body = parse_object(create.response.body);
    auto const* room_id = string_member(create_body, "room_id");
    REQUIRE(room_id != nullptr);
    fixture.room_id = *room_id;
    REQUIRE(merovingian::homeserver::handle_client_server_request(
                runtime, {"POST", "/_matrix/client/v3/rooms/" + fixture.room_id + "/join", fixture.bob, "{}"})
                .response.status == 200U);

    auto binding = merovingian::database::PersistentThreePidBinding{};
    binding.user_id = "@alice:example.org";
    binding.medium = "email";
    binding.address = std::string{alice_address};
    binding.added_at_ms = 1700000000000U;
    binding.validated_at_ms = 1700000000000U;
    REQUIRE(merovingian::database::store_account_threepid(runtime.homeserver.database.persistent_store, binding));

    auto const pusher = merovingian::homeserver::handle_client_server_request(
        runtime, {"POST", "/_matrix/client/v3/pushers/set", fixture.alice,
                  R"({"app_display_name":"Mail","app_id":"m.email","data":{},"device_display_name":"Inbox",)"
                  R"("kind":"email","lang":"en","pushkey":")" +
                      std::string{alice_address} + R"("})"});
    REQUIRE(pusher.response.status == 200U);
    return fixture;
}

// Bob sends a message to the room. Returns its event ID.
auto bob_says(ClientServerRuntime& runtime, EmailFixture const& fixture, std::string const& txn_id,
              std::string const& text) -> std::string
{
    auto const sent = merovingian::homeserver::handle_client_server_request(
        runtime, {"PUT", "/_matrix/client/v3/rooms/" + fixture.room_id + "/send/m.room.message/" + txn_id, fixture.bob,
                  R"({"msgtype":"m.text","body":")" + text + R"("})"});
    REQUIRE(sent.response.status == 200U);
    auto const body = parse_object(sent.response.body);
    auto const* event_id = string_member(body, "event_id");
    REQUIRE(event_id != nullptr);
    return *event_id;
}

// Runs the email job once with a clock past every delay and throttle the default policy sets.
auto run_email_job(ClientServerRuntime& runtime) -> void
{
    auto const stop = merovingian::homeserver::StopFlag{};
    std::ignore = merovingian::homeserver::send_due_email_notifications(
        runtime.homeserver, stop, std::chrono::steady_clock::now() + std::chrono::hours{2});
}

[[nodiscard]] auto contains(std::vector<std::string> const& lines, std::string_view needle) -> bool
{
    return std::ranges::any_of(lines, [needle](std::string const& line) {
        return line.find(needle) != std::string::npos;
    });
}

} // namespace

SCENARIO("A notification for an email pusher is mailed, as an unread count only, after the delay",
         "[integration][push][email]")
{
    if (!smtp_supported(RelayMode::implicit_tls))
    {
        SKIP(smtp_unsupported);
    }

    GIVEN("an implicit-TLS relay with SMTP AUTH and Alice's email pusher")
    {
        auto const relay = MockSmtpRelay{RelayMode::implicit_tls};
        auto started = merovingian::homeserver::start_client_server(email_test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        relay.install(runtime, true);
        auto const fixture = alice_with_email_pusher(runtime);

        WHEN("Bob sends a message and the email job runs once the delay has passed")
        {
            std::ignore = bob_says(runtime, fixture, "txn1", "secret lunch plans");
            REQUIRE(relay.connections() == 0U);
            run_email_job(runtime);
            auto const delivered = relay.delivered();

            THEN("one email went to Alice's address from the configured sender, over TLS, after AUTH")
            {
                REQUIRE(delivered.size() == 1U);
                auto const& session = delivered.front();
                REQUIRE(session.tls);
                REQUIRE(contains(session.commands, "MAIL FROM:<matrix@example.org>"));
                REQUIRE(contains(session.commands, "RCPT TO:<alice@example.net>"));
                REQUIRE(contains(session.commands, "AG1haWxlcgBodW50ZXIyLXNtdHA="));
            }

            THEN("it gives the unread count and none of the message")
            {
                REQUIRE(delivered.size() == 1U);
                auto const& data = delivered.front().data;
                REQUIRE(data.find("Subject: 1 unread notification on example.org") != std::string::npos);
                REQUIRE(data.find("To: alice@example.net") != std::string::npos);
                REQUIRE(data.find("lunch") == std::string::npos);
                REQUIRE(data.find("@bob:example.org") == std::string::npos);
                REQUIRE(data.find(fixture.room_id) == std::string::npos);
            }

            THEN("nothing more is due")
            {
                REQUIRE_FALSE(runtime.homeserver.email_digest_queue_->next_due().has_value());
            }
        }

        WHEN("Bob sends two messages before the email is due")
        {
            std::ignore = bob_says(runtime, fixture, "txn1", "one");
            std::ignore = bob_says(runtime, fixture, "txn2", "two");
            run_email_job(runtime);

            THEN("one email reports both")
            {
                auto const delivered = relay.delivered();
                REQUIRE(delivered.size() == 1U);
                REQUIRE(delivered.front().data.find("Subject: 2 unread notifications") != std::string::npos);
            }
        }
    }
}

SCENARIO("No email is sent when the user has read everything before it is due", "[integration][push][email]")
{
    GIVEN("a relay and Alice's email pusher")
    {
        auto const relay = MockSmtpRelay{RelayMode::implicit_tls};
        auto started = merovingian::homeserver::start_client_server(email_test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        relay.install(runtime);
        auto const fixture = alice_with_email_pusher(runtime);

        WHEN("Bob sends a message, Alice reads it on another device, and the email job runs")
        {
            auto const event_id = bob_says(runtime, fixture, "txn1", "hello");
            auto const receipt = merovingian::homeserver::handle_client_server_request(
                runtime, {"POST", "/_matrix/client/v3/rooms/" + fixture.room_id + "/receipt/m.read/" + event_id,
                          fixture.alice, "{}"});
            REQUIRE(receipt.response.status == 200U);
            run_email_job(runtime);

            THEN("the relay is never contacted and nothing is left due")
            {
                REQUIRE(relay.connections() == 0U);
                REQUIRE_FALSE(runtime.homeserver.email_digest_queue_->next_due().has_value());
            }
        }
    }
}

// ADR-0904: the count behind an email stops at a byte budget. Stopping early at 0 does not mean that nothing is unread.
SCENARIO("Large events the user is not notified of do not suppress the email about an unread message",
         "[integration][push][email][push-badge][security]")
{
    if (!smtp_supported(RelayMode::implicit_tls))
    {
        SKIP(smtp_unsupported);
    }

    GIVEN("a relay and Alice's email pusher")
    {
        auto const relay = MockSmtpRelay{RelayMode::implicit_tls};
        auto started = merovingian::homeserver::start_client_server(email_test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        relay.install(runtime);
        auto const fixture = alice_with_email_pusher(runtime);

        // Events of Bob's that notify nobody: `$noise0`, `$noise1` and so on in Alice's first room.
        auto const add_noise_to = [&runtime](std::string const& room_id, std::string const& prefix, int events,
                                             std::size_t bytes) {
            auto& store = runtime.homeserver.database.persistent_store;
            for (auto number = 0; number < events; ++number)
            {
                auto event = merovingian::database::PersistentEvent{};
                event.event_id = prefix + std::to_string(number);
                event.room_id = room_id;
                event.sender_user_id = "@bob:example.org";
                event.json = R"({"content":{"body":")" + std::string(bytes, 'x') +
                             R"("},"origin_server_ts":1,"room_id":")" + room_id +
                             R"(","sender":"@bob:example.org","type":"org.example.noise"})";
                event.stream_ordering = merovingian::homeserver::allocate_stream_ordering(runtime.homeserver.database);
                store.events.push_back(std::move(event));
            }
        };
        // Forty events of 60,000 bytes are far more than the bytes the unread count may read in one room (ADR-0904).
        auto const add_noise = [&add_noise_to, &fixture]() {
            add_noise_to(fixture.room_id, "$noise", 40, 60000U);
        };

        WHEN("Bob sends a message, and three hundred events of 1.2 KB that notify nobody follow in each of eight rooms")
        {
            std::ignore = bob_says(runtime, fixture, "txn1", "hello");
            for (auto number = 0; number < 8; ++number)
            {
                auto const create = merovingian::homeserver::handle_client_server_request(
                    runtime, {"POST", "/_matrix/client/v3/createRoom", fixture.bob,
                              R"({"preset":"private_chat","invite":["@alice:example.org"]})"});
                REQUIRE(create.response.status == 200U);
                auto const create_body = parse_object(create.response.body);
                auto const* room_id = string_member(create_body, "room_id");
                REQUIRE(room_id != nullptr);
                REQUIRE(merovingian::homeserver::handle_client_server_request(
                            runtime, {"POST", "/_matrix/client/v3/rooms/" + *room_id + "/join", fixture.alice, "{}"})
                            .response.status == 200U);
                add_noise_to(*room_id, "$busy" + std::to_string(number) + "_", 300, 1000U);
            }
            run_email_job(runtime);

            THEN("the count is complete, and the email gives it")
            {
                auto const delivered = relay.delivered();
                REQUIRE(delivered.size() == 1U);
                REQUIRE(delivered.front().data.find("Subject: 1 unread notification on example.org") !=
                        std::string::npos);
            }
        }

        WHEN("Bob sends a message, forty events of 60,000 bytes that notify nobody follow, and the email job runs")
        {
            std::ignore = bob_says(runtime, fixture, "txn1", "hello");
            add_noise();
            run_email_job(runtime);

            THEN("the email is sent, without a number")
            {
                auto const delivered = relay.delivered();
                REQUIRE(delivered.size() == 1U);
                REQUIRE(delivered.front().data.find("Subject: Unread notifications on example.org") !=
                        std::string::npos);
                REQUIRE(delivered.front().data.find("You may have unread notifications on example.org.") !=
                        std::string::npos);
                REQUIRE_FALSE(runtime.homeserver.email_digest_queue_->next_due().has_value());
            }
        }

        // ADR-0943: the walk ends at its limit of rows, below the message that asked for the email.
        WHEN("Alice reads that message with a receipt for the main timeline, and older events exceed the limit of rows")
        {
            add_noise_to("!elsewhere:example.org", "$old", 11000, 10U);
            auto const event_id = bob_says(runtime, fixture, "txn1", "hello");
            auto const receipt = merovingian::homeserver::handle_client_server_request(
                runtime, {"POST", "/_matrix/client/v3/rooms/" + fixture.room_id + "/receipt/m.read/" + event_id,
                          fixture.alice, R"({"thread_id":"main"})"});
            REQUIRE(receipt.response.status == 200U);
            run_email_job(runtime);

            THEN("nothing since the message is unread, and no email is sent")
            {
                REQUIRE(relay.connections() == 0U);
                REQUIRE_FALSE(runtime.homeserver.email_digest_queue_->next_due().has_value());
            }
        }

        WHEN("Bob sends a message, and more events than the limit of rows follow in a room she is not in")
        {
            std::ignore = bob_says(runtime, fixture, "txn1", "hello");
            add_noise_to("!elsewhere:example.org", "$new", 11000, 10U);
            run_email_job(runtime);

            THEN("the count does not reach the message, and the email is sent without a number")
            {
                auto const delivered = relay.delivered();
                REQUIRE(delivered.size() == 1U);
                REQUIRE(delivered.front().data.find("Subject: Unread notifications on example.org") !=
                        std::string::npos);
            }
        }

        WHEN("Alice reads the room up to the last of those events before the email job runs")
        {
            std::ignore = bob_says(runtime, fixture, "txn1", "hello");
            add_noise();
            auto const receipt = merovingian::homeserver::handle_client_server_request(
                runtime, {"POST", "/_matrix/client/v3/rooms/" + fixture.room_id + "/receipt/m.read/$noise39",
                          fixture.alice, "{}"});
            REQUIRE(receipt.response.status == 200U);
            run_email_job(runtime);

            THEN("nothing is unread, and no email is sent")
            {
                REQUIRE(relay.connections() == 0U);
                REQUIRE_FALSE(runtime.homeserver.email_digest_queue_->next_due().has_value());
            }
        }
    }
}

SCENARIO("An email pusher whose address has left the account sends nothing and is removed",
         "[integration][push][email][security]")
{
    GIVEN("a relay and Alice's email pusher with a notification due")
    {
        auto const relay = MockSmtpRelay{RelayMode::implicit_tls};
        auto started = merovingian::homeserver::start_client_server(email_test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        relay.install(runtime);
        auto const fixture = alice_with_email_pusher(runtime);
        std::ignore = bob_says(runtime, fixture, "txn1", "hello");

        WHEN("the address stops being Alice's 3PID by a path that leaves the pusher, and the job runs")
        {
            // Directly in the store: the client API's 3PID delete removes the pusher itself, which
            // test_client_server_conformance.cpp covers. This is the job's own re-check.
            REQUIRE(merovingian::database::delete_account_threepid(runtime.homeserver.database.persistent_store,
                                                                   "@alice:example.org", "email", alice_address));
            run_email_job(runtime);

            THEN("no email is sent and the pusher is gone")
            {
                REQUIRE(relay.connections() == 0U);
                REQUIRE(merovingian::database::list_pushers_for_user(runtime.homeserver.database.persistent_store,
                                                                     "@alice:example.org")
                            .empty());
            }
        }
    }
}

SCENARIO("Deleting an email pusher drops the email due to it", "[integration][push][email]")
{
    GIVEN("a relay and Alice's email pusher with a notification due")
    {
        auto const relay = MockSmtpRelay{RelayMode::implicit_tls};
        auto started = merovingian::homeserver::start_client_server(email_test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        relay.install(runtime);
        auto const fixture = alice_with_email_pusher(runtime);
        std::ignore = bob_says(runtime, fixture, "txn1", "hello");
        auto const due_before_delete = runtime.homeserver.email_digest_queue_->next_due().has_value();

        WHEN("Alice deletes the pusher with kind null and the email job runs")
        {
            auto const deleted = merovingian::homeserver::handle_client_server_request(
                runtime, {"POST", "/_matrix/client/v3/pushers/set", fixture.alice,
                          R"({"app_id":"m.email","kind":null,"pushkey":")" + std::string{alice_address} + R"("})"});
            auto const due_after_delete = runtime.homeserver.email_digest_queue_->next_due().has_value();
            run_email_job(runtime);

            THEN("the email that was due is dropped and the relay is never contacted")
            {
                REQUIRE(due_before_delete);
                REQUIRE(deleted.response.status == 200U);
                REQUIRE_FALSE(due_after_delete);
                REQUIRE(relay.connections() == 0U);
            }
        }
    }
}

SCENARIO("Deleting an email pusher matches its address in any letter case", "[integration][push][email]")
{
    GIVEN("Alice's email pusher and a second one for the same address in another case, with an email due")
    {
        auto const relay = MockSmtpRelay{RelayMode::implicit_tls};
        auto started = merovingian::homeserver::start_client_server(email_test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        relay.install(runtime);
        auto const fixture = alice_with_email_pusher(runtime);
        auto const second = merovingian::homeserver::handle_client_server_request(
            runtime, {"POST", "/_matrix/client/v3/pushers/set", fixture.alice,
                      R"({"app_display_name":"Mail","app_id":"m.email","data":{},"device_display_name":"Inbox",)"
                      R"("kind":"email","lang":"en","pushkey":"Alice@Example.net","append":true})"});
        std::ignore = bob_says(runtime, fixture, "txn1", "hello");
        auto const pushers_before = merovingian::database::list_pushers_for_user(
                                        runtime.homeserver.database.persistent_store, "@alice:example.org")
                                        .size();
        auto const due_before_delete = runtime.homeserver.email_digest_queue_->next_due().has_value();

        WHEN("Alice deletes it with kind null, naming the address in yet another case, and the job runs")
        {
            auto const deleted = merovingian::homeserver::handle_client_server_request(
                runtime, {"POST", "/_matrix/client/v3/pushers/set", fixture.alice,
                          R"({"app_id":"m.email","kind":null,"pushkey":"ALICE@EXAMPLE.NET"})"});
            run_email_job(runtime);

            THEN("every email pusher for that address is gone, nothing is due, and nothing is sent")
            {
                REQUIRE(second.response.status == 200U);
                REQUIRE(pushers_before == 2U);
                REQUIRE(due_before_delete);
                REQUIRE(deleted.response.status == 200U);
                REQUIRE(merovingian::database::list_pushers_for_user(runtime.homeserver.database.persistent_store,
                                                                     "@alice:example.org")
                            .empty());
                REQUIRE_FALSE(runtime.homeserver.email_digest_queue_->next_due().has_value());
                REQUIRE(relay.connections() == 0U);
            }
        }
    }
}

SCENARIO("Removing an email address reports a failed write and a retry finishes the job",
         "[integration][push][email][sqlite]")
{
    GIVEN("a SQLite-backed server where Alice holds alice@example.net with an email pusher for it")
    {
        auto const database = TemporarySqliteDatabase{};
        auto const relay = MockSmtpRelay{RelayMode::implicit_tls};
        auto started = merovingian::homeserver::start_client_server(email_test_config(database.config()));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        relay.install(runtime);
        auto const fixture = alice_with_email_pusher(runtime);
        auto const remove_address = [&runtime, &fixture]() {
            return merovingian::homeserver::handle_client_server_request(
                       runtime, {"POST", "/_matrix/client/v3/account/3pid/delete", fixture.alice,
                                 R"({"medium":"email","address":"alice@example.net"})"})
                .response.status;
        };
        auto const pusher_count = [&runtime]() {
            return merovingian::database::list_pushers_for_user(runtime.homeserver.database.persistent_store,
                                                                "@alice:example.org")
                .size();
        };
        auto const holds_address = [&runtime]() {
            return merovingian::database::find_account_threepid(runtime.homeserver.database.persistent_store,
                                                                "@alice:example.org", "email", alice_address)
                .has_value();
        };

        WHEN("the 3PID cannot be deleted")
        {
            auto fault = SqliteDeleteFault{database.path(), "account_threepids"};
            auto const status = remove_address();

            THEN("the failure is reported, and the address and its pusher are both kept")
            {
                REQUIRE(status == 500U);
                REQUIRE(holds_address());
                REQUIRE(pusher_count() == 1U);
            }

            AND_WHEN("the write works again and Alice retries")
            {
                fault.clear();
                auto const retried = remove_address();

                THEN("the address and its pusher are both gone")
                {
                    REQUIRE(retried == 200U);
                    REQUIRE_FALSE(holds_address());
                    REQUIRE(pusher_count() == 0U);
                }
            }
        }

        WHEN("the email pusher cannot be deleted after the 3PID is")
        {
            auto fault = SqliteDeleteFault{database.path(), "pushers"};
            auto const status = remove_address();

            THEN("the failure is reported rather than a success with the pusher left behind")
            {
                REQUIRE(status == 500U);
                REQUIRE_FALSE(holds_address());
                REQUIRE(pusher_count() == 1U);
            }

            AND_WHEN("the write works again and Alice retries")
            {
                fault.clear();
                auto const retried = remove_address();

                THEN("the pusher is removed too")
                {
                    REQUIRE(retried == 200U);
                    REQUIRE(pusher_count() == 0U);
                }
            }
        }
    }
}

SCENARIO("A deactivated account is never mailed", "[integration][push][email][security]")
{
    GIVEN("a relay and Alice's email pusher with a notification due")
    {
        auto const relay = MockSmtpRelay{RelayMode::implicit_tls};
        auto started = merovingian::homeserver::start_client_server(email_test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        relay.install(runtime);
        auto const fixture = alice_with_email_pusher(runtime);
        std::ignore = bob_says(runtime, fixture, "txn1", "hello");

        WHEN("Alice deactivates her account, keeping the pusher and the address, and the job runs")
        {
            auto const deactivated = merovingian::homeserver::handle_client_server_request(
                runtime, {"POST", "/_matrix/client/v3/account/deactivate", fixture.alice,
                          R"({"auth":{"type":"m.login.password","password":"CorrectHorse7!"}})"});
            run_email_job(runtime);

            THEN("the relay is never contacted and nothing is left due")
            {
                REQUIRE(deactivated.response.status == 200U);
                REQUIRE(relay.connections() == 0U);
                REQUIRE_FALSE(runtime.homeserver.email_digest_queue_->next_due().has_value());
            }
        }
    }
}

SCENARIO("An unreadable SMTP password file sends nothing and keeps the email due",
         "[integration][push][email][security]")
{
    if (!smtp_supported(RelayMode::implicit_tls))
    {
        SKIP(smtp_unsupported);
    }

    GIVEN("a relay with SMTP AUTH whose password file has gone, and a notification due")
    {
        auto const relay = MockSmtpRelay{RelayMode::implicit_tls};
        auto started = merovingian::homeserver::start_client_server(email_test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        relay.install(runtime, true);
        runtime.homeserver.config.server().email.password_file =
            (merovingian::tests::temporary_directory() / "merovingian-no-such-smtp-password").string();
        auto const fixture = alice_with_email_pusher(runtime);
        std::ignore = bob_says(runtime, fixture, "txn1", "hello");

        WHEN("the email job runs")
        {
            run_email_job(runtime);

            THEN("the relay is never contacted and the email is due again later")
            {
                REQUIRE(relay.connections() == 0U);
                REQUIRE(runtime.homeserver.email_digest_queue_->next_due().has_value());
            }
        }
    }
}

SCENARIO("An email job asked to stop sends nothing and keeps the email due", "[integration][push][email]")
{
    GIVEN("a relay and Alice's email pusher with a notification due")
    {
        auto const relay = MockSmtpRelay{RelayMode::implicit_tls};
        auto started = merovingian::homeserver::start_client_server(email_test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        relay.install(runtime);
        auto const fixture = alice_with_email_pusher(runtime);
        std::ignore = bob_says(runtime, fixture, "txn1", "hello");

        WHEN("the job runs with a stop already requested")
        {
            auto stop = merovingian::homeserver::StopFlag{};
            stop.request_stop();
            std::ignore = merovingian::homeserver::send_due_email_notifications(
                runtime.homeserver, stop, std::chrono::steady_clock::now() + std::chrono::hours{2});

            THEN("the relay is never contacted and the email is put back to be sent later")
            {
                REQUIRE(relay.connections() == 0U);
                REQUIRE(runtime.homeserver.email_digest_queue_->next_due().has_value());
            }
        }
    }
}

SCENARIO("A submission relay must start TLS before mail is sent to it", "[integration][push][email][security]")
{
    if (!smtp_supported(RelayMode::starttls))
    {
        SKIP(smtp_unsupported);
    }

    GIVEN("a relay that offers STARTTLS")
    {
        auto const relay = MockSmtpRelay{RelayMode::starttls};
        auto started = merovingian::homeserver::start_client_server(email_test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        relay.install(runtime);
        auto const fixture = alice_with_email_pusher(runtime);

        WHEN("an email is due")
        {
            std::ignore = bob_says(runtime, fixture, "txn1", "hello");
            run_email_job(runtime);

            THEN("it is delivered after STARTTLS")
            {
                auto const delivered = relay.delivered();
                REQUIRE(delivered.size() == 1U);
                REQUIRE(delivered.front().tls);
                REQUIRE(contains(delivered.front().commands, "STARTTLS"));
            }
        }
    }

    GIVEN("a relay that never offers STARTTLS, configured with TLS required")
    {
        auto const relay = MockSmtpRelay{RelayMode::cleartext};
        auto started = merovingian::homeserver::start_client_server(email_test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        relay.install(runtime);
        auto& email_config = runtime.homeserver.config.server().email;
        email_config.smtp_url = "smtp://" + std::string{smtp_host} + ":" +
                                email_config.smtp_url.substr(email_config.smtp_url.rfind(':') + 1U);
        email_config.require_tls = true;
        auto const fixture = alice_with_email_pusher(runtime);

        WHEN("an email is due")
        {
            std::ignore = bob_says(runtime, fixture, "txn1", "hello");
            run_email_job(runtime);

            THEN("no envelope or message is sent in cleartext, and the email is due again later")
            {
                auto const sessions = relay.wait_for_sessions(1U);
                REQUIRE_FALSE(sessions.empty());
                for (auto const& session : sessions)
                {
                    REQUIRE_FALSE(session.message_accepted);
                    REQUIRE_FALSE(contains(session.commands, "MAIL FROM"));
                    REQUIRE_FALSE(contains(session.commands, "RCPT TO"));
                }
                REQUIRE(runtime.homeserver.email_digest_queue_->next_due().has_value());
            }
        }
    }
}

// The SMTP floor is TLS 1.3 (ADR-0880), above CASA 4.1.1's TLS 1.2 (ASVS 9.1.2; NIST SP 800-52r2): a relay that
// offers only TLS 1.2 is refused, even with a forward-secret AEAD suite that libcurl and OpenSSL accept by default.
SCENARIO("A relay that offers only TLS 1.2 is not sent mail", "[integration][push][email][security][casa]")
{
    if (!smtp_supported(RelayMode::implicit_tls))
    {
        SKIP(smtp_unsupported);
    }

    auto const suite = GENERATE(as<char const*>{}, "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-CHACHA20-POLY1305");

    GIVEN("an implicit-TLS relay pinned to TLS 1.2 that offers only the suite " + std::string{suite})
    {
        auto const relay = MockSmtpRelay{RelayMode::implicit_tls, suite};
        auto started = merovingian::homeserver::start_client_server(email_test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        relay.install(runtime);
        auto const fixture = alice_with_email_pusher(runtime);

        WHEN("an email is due")
        {
            std::ignore = bob_says(runtime, fixture, "txn1", "hello");
            run_email_job(runtime);

            THEN("no TLS session is made, nothing is sent, and the email is due again later")
            {
                auto const sessions = relay.wait_for_sessions(1U);
                REQUIRE_FALSE(sessions.empty());
                for (auto const& session : sessions)
                {
                    REQUIRE_FALSE(session.tls);
                    REQUIRE_FALSE(session.message_accepted);
                    REQUIRE(session.commands.empty());
                }
                REQUIRE(runtime.homeserver.email_digest_queue_->next_due().has_value());
            }
        }
    }
}

SCENARIO("A cleartext relay at a loopback literal is used when TLS is explicitly not required",
         "[integration][push][email]")
{
    if (!smtp_supported(RelayMode::cleartext))
    {
        SKIP(smtp_unsupported);
    }

    GIVEN("a local cleartext relay with require_tls=false")
    {
        auto const relay = MockSmtpRelay{RelayMode::cleartext};
        auto started = merovingian::homeserver::start_client_server(email_test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        relay.install(runtime);
        auto const fixture = alice_with_email_pusher(runtime);

        WHEN("an email is due")
        {
            std::ignore = bob_says(runtime, fixture, "txn1", "hello");
            run_email_job(runtime);

            THEN("it is delivered")
            {
                auto const delivered = relay.delivered();
                REQUIRE(delivered.size() == 1U);
                REQUIRE_FALSE(delivered.front().tls);
            }
        }
    }
}

namespace
{

// The reset code in the message a relay took: the indented line after "is:".
[[nodiscard]] auto reset_code_in(SmtpSession const& session) -> std::string
{
    auto const marker = std::string_view{"\r\n    "};
    auto const at = session.data.find(marker);
    if (at == std::string::npos)
    {
        return {};
    }
    auto const begin = at + marker.size();
    return session.data.substr(begin, session.data.find("\r\n", begin) - begin);
}

[[nodiscard]] auto post_json(ClientServerRuntime& runtime, std::string const& target, std::string const& body,
                             std::string const& token = {}) -> merovingian::homeserver::DispatchResult
{
    return merovingian::homeserver::handle_client_server_request(runtime, {"POST", target, token, body});
}

[[nodiscard]] auto login_status(ClientServerRuntime& runtime, std::string const& password, std::string const& device)
    -> std::uint16_t
{
    return post_json(
               runtime, "/_matrix/client/v3/login",
               R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@alice:example.org"},"password":")" +
                   password + R"(","device_id":")" + device + R"("})")
        .response.status;
}

[[nodiscard]] auto reset_with(ClientServerRuntime& runtime, std::string const& sid, std::string const& secret,
                              std::string const& password, std::string const& extra = {})
    -> merovingian::homeserver::DispatchResult
{
    return post_json(runtime, "/_matrix/client/v3/account/password",
                     R"({"new_password":")" + password + R"(",)" + extra +
                         R"("auth":{"type":"m.login.email.identity","threepid_creds":{"sid":")" + sid +
                         R"(","client_secret":")" + secret + R"("}}})");
}

constexpr auto reset_submit_path =
    std::string_view{"/_matrix/client/unstable/org.merovingian/account/password/email/submitToken"};

} // namespace

// Spec: Client-Server API v1.19, POST /account/password/email/requestToken, User-Interactive Authentication
// (m.login.email.identity) and POST /account/password. The code travels by email to the address on the account;
// ADR-0481 defines the submit step the requestToken answer's `submit_url` names.
SCENARIO("A user who cannot sign in resets the password with a code emailed to their address",
         "[integration][email][password-reset]")
{
    // This end-to-end scenario validates the complete email-based password reset flow.
    // If SMTP is unavailable in the current environment, skip to avoid a flaky false failure.
    if (!smtp_supported(RelayMode::cleartext))
    {
        SKIP(smtp_unsupported);
    }

    // Arrange baseline state: existing user session, email identity, and a relay that captures outbound mail.
    GIVEN("an account with a signed-in device, an email address on it, and a relay")
    {
        auto const relay = MockSmtpRelay{RelayMode::cleartext};
        auto started = merovingian::homeserver::start_client_server(email_test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        relay.install(runtime);
        auto const device_token = register_and_login(runtime, "alice");
        auto binding = merovingian::database::PersistentThreePidBinding{};
        binding.user_id = "@alice:example.org";
        binding.medium = "email";
        binding.address = std::string{alice_address};
        binding.added_at_ms = 1700000000000U;
        binding.validated_at_ms = 1700000000000U;
        REQUIRE(merovingian::database::store_account_threepid(runtime.homeserver.database.persistent_store, binding));
        auto const submit = std::string{reset_submit_path};

        WHEN("the user requests a code, submits it, and sets a new password")
        {
            auto const requested =
                post_json(runtime, "/_matrix/client/v3/account/password/email/requestToken",
                          R"({"client_secret":"reset_secret_1","email":"alice@example.net","send_attempt":1})");
            REQUIRE(requested.response.status == 200U);
            auto const requested_body = parse_object(requested.response.body);
            auto const* sid = string_member(requested_body, "sid");
            REQUIRE(sid != nullptr);
            auto const sessions = relay.delivered();
            REQUIRE(sessions.size() == 1U);
            auto const code = reset_code_in(sessions.front());
            REQUIRE(code.size() == 8U);
            // The message names the server and carries the code, and nothing of the account.
            REQUIRE(sessions.front().data.find("@alice") == std::string::npos);

            auto const wrong = post_json(
                runtime, submit, R"({"sid":")" + *sid + R"(","client_secret":"reset_secret_1","token":"ZZZZZZZZ"})");
            auto const right =
                post_json(runtime, submit,
                          R"({"sid":")" + *sid + R"(","client_secret":"reset_secret_1","token":")" + code + R"("})");
            auto const changed = reset_with(runtime, *sid, "reset_secret_1", "BrandNewPass9!");

            THEN("the password changes, the old one stops working and every old access token is revoked")
            {
                REQUIRE(wrong.response.status == 400U);
                REQUIRE(right.response.status == 200U);
                REQUIRE(changed.response.status == 200U);
                REQUIRE(login_status(runtime, "CorrectHorse7!", "OLD") != 200U);
                REQUIRE(login_status(runtime, "BrandNewPass9!", "NEW") == 200U);
                auto const whoami = merovingian::homeserver::handle_client_server_request(
                    runtime, {"GET", "/_matrix/client/v3/account/whoami", device_token, {}});
                REQUIRE(whoami.response.status == 401U);
            }

            THEN("the session is spent: the same credentials cannot reset the password again")
            {
                auto const again = reset_with(runtime, *sid, "reset_secret_1", "AnotherPass8!");
                REQUIRE(again.response.status == 401U);
                REQUIRE(login_status(runtime, "BrandNewPass9!", "NEW2") == 200U);
            }
        }

        WHEN("the code is submitted in lower case and a weak password is tried first")
        {
            auto const requested =
                post_json(runtime, "/_matrix/client/v3/account/password/email/requestToken",
                          R"({"client_secret":"reset_secret_2","email":"Alice@Example.NET","send_attempt":1})");
            REQUIRE(requested.response.status == 200U);
            auto const requested_body = parse_object(requested.response.body);
            auto const* sid = string_member(requested_body, "sid");
            REQUIRE(sid != nullptr);
            auto const sessions = relay.delivered();
            REQUIRE(sessions.size() == 1U);
            auto code = reset_code_in(sessions.front());
            for (auto& c : code)
            {
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            }
            auto const submitted =
                post_json(runtime, submit,
                          R"({"sid":")" + *sid + R"(","client_secret":"reset_secret_2","token":")" + code + R"("})");
            auto const weak = reset_with(runtime, *sid, "reset_secret_2", "a");
            auto const strong =
                reset_with(runtime, *sid, "reset_secret_2", "BrandNewPass9!", R"("logout_devices":false,)");

            THEN("the code matches case-insensitively, the weak password is refused and keeps the session, and "
                 "logout_devices=false spares the old token")
            {
                REQUIRE(submitted.response.status == 200U);
                REQUIRE(weak.response.status == 400U);
                REQUIRE(strong.response.status == 200U);
                auto const whoami = merovingian::homeserver::handle_client_server_request(
                    runtime, {"GET", "/_matrix/client/v3/account/whoami", device_token, {}});
                REQUIRE(whoami.response.status == 200U);
            }
        }

        WHEN("a code is requested for an address no account holds")
        {
            auto const requested =
                post_json(runtime, "/_matrix/client/v3/account/password/email/requestToken",
                          R"({"client_secret":"reset_secret_3","email":"nobody@example.net","send_attempt":1})");

            THEN("the answer is 200 and the relay is never contacted")
            {
                REQUIRE(requested.response.status == 200U);
                // Sends run in the background: give any send time to reach the relay before asserting none did.
                std::this_thread::sleep_for(std::chrono::milliseconds{500});
                REQUIRE(relay.connections() == 0U);
            }
        }
    }
}

namespace
{

struct ResetFixture final
{
    std::string device_token{};
};

[[nodiscard]] auto reset_fixture(ClientServerRuntime& runtime) -> ResetFixture
{
    auto fixture = ResetFixture{register_and_login(runtime, "alice")};
    auto binding = merovingian::database::PersistentThreePidBinding{};
    binding.user_id = "@alice:example.org";
    binding.medium = "email";
    binding.address = std::string{alice_address};
    binding.added_at_ms = 1700000000000U;
    binding.validated_at_ms = 1700000000000U;
    REQUIRE(merovingian::database::store_account_threepid(runtime.homeserver.database.persistent_store, binding));
    return fixture;
}

[[nodiscard]] auto request_code(ClientServerRuntime& runtime, std::string const& address, std::string const& secret,
                                int attempt) -> merovingian::homeserver::DispatchResult
{
    return post_json(runtime, "/_matrix/client/v3/account/password/email/requestToken",
                     R"({"client_secret":")" + secret + R"(","email":")" + address + R"(","send_attempt":)" +
                         std::to_string(attempt) + "}");
}

[[nodiscard]] auto sid_from(merovingian::homeserver::DispatchResult const& result) -> std::string
{
    auto const body = parse_object(result.response.body);
    auto const* sid = string_member(body, "sid");
    return sid == nullptr ? std::string{} : *sid;
}

[[nodiscard]] auto submit_code(ClientServerRuntime& runtime, std::string const& sid, std::string const& secret,
                               std::string const& code) -> merovingian::homeserver::DispatchResult
{
    return post_json(runtime, std::string{reset_submit_path},
                     R"({"sid":")" + sid + R"(","client_secret":")" + secret + R"(","token":")" + code + R"("})");
}

[[nodiscard]] auto errcode_from(merovingian::homeserver::DispatchResult const& result) -> std::string
{
    auto const body = parse_object(result.response.body);
    auto const* errcode = string_member(body, "errcode");
    return errcode == nullptr ? std::string{} : *errcode;
}

} // namespace

// ADR-0481: five wrong codes end a session, a session opened for an address no account holds can never validate,
// and a session that reset a password is spent.
SCENARIO("A password-reset session is bounded, cannot validate without an account, and is single use",
         "[integration][email][password-reset]")
{
    if (!smtp_supported(RelayMode::cleartext))
    {
        SKIP(smtp_unsupported);
    }

    GIVEN("an account with an email address, and a relay")
    {
        auto const relay = MockSmtpRelay{RelayMode::cleartext};
        auto started = merovingian::homeserver::start_client_server(email_test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        relay.install(runtime);
        std::ignore = reset_fixture(runtime);

        WHEN("five wrong codes are submitted and then the right one")
        {
            auto const sid = sid_from(request_code(runtime, std::string{alice_address}, "cap_secret", 1));
            auto const code = reset_code_in(relay.delivered().front());
            REQUIRE(code.size() == 8U);
            for (auto attempt = 0; attempt < 5; ++attempt)
            {
                REQUIRE(errcode_from(submit_code(runtime, sid, "cap_secret", "ZZZZZZZZ")) == "M_TOKEN_INCORRECT");
            }
            auto const right_after = submit_code(runtime, sid, "cap_secret", code);

            THEN("the session is over: even the right code is M_SESSION_EXPIRED and nothing resets")
            {
                REQUIRE(right_after.response.status == 400U);
                REQUIRE(errcode_from(right_after) == "M_SESSION_EXPIRED");
                REQUIRE(reset_with(runtime, sid, "cap_secret", "BrandNewPass9!").response.status == 401U);
                REQUIRE(login_status(runtime, "CorrectHorse7!", "STILL") == 200U);
            }
        }

        WHEN("a session is opened for an address no account holds and every kind of code is tried")
        {
            auto const sid = sid_from(request_code(runtime, "nobody@example.net", "ghost_secret", 1));
            // The placeholder an empty code is compared against must never be accepted as a code.
            auto const dummy = submit_code(runtime, sid, "ghost_secret", "--------");
            auto const wrong = submit_code(runtime, sid, "ghost_secret", "AAAAAAAA");
            auto const empty = submit_code(runtime, sid, "ghost_secret", "");

            THEN("none validates, and resetting with the session fails")
            {
                for (auto const* result : {&dummy, &wrong, &empty})
                {
                    REQUIRE(result->response.status == 400U);
                    REQUIRE(errcode_from(*result) == "M_TOKEN_INCORRECT");
                }
                REQUIRE(reset_with(runtime, sid, "ghost_secret", "BrandNewPass9!").response.status == 401U);
            }
        }

        WHEN("a session has reset the password once")
        {
            auto const sid = sid_from(request_code(runtime, std::string{alice_address}, "once_secret", 1));
            auto const code = reset_code_in(relay.delivered().front());
            REQUIRE(submit_code(runtime, sid, "once_secret", code).response.status == 200U);
            REQUIRE(reset_with(runtime, sid, "once_secret", "BrandNewPass9!").response.status == 200U);
            auto const again = reset_with(runtime, sid, "once_secret", "AnotherPass8!");
            auto const submit_again = submit_code(runtime, sid, "once_secret", code);

            THEN("it is spent: a second reset is 401, the session is gone, and the first password stands")
            {
                REQUIRE(again.response.status == 401U);
                REQUIRE(submit_again.response.status == 400U);
                REQUIRE(errcode_from(submit_again) == "M_SESSION_EXPIRED");
                REQUIRE(login_status(runtime, "BrandNewPass9!", "ONCE") == 200U);
                REQUIRE(login_status(runtime, "AnotherPass8!", "ONCE2") != 200U);
            }
        }
    }
}

// ADR-0481: one reset email per address per minute, whatever the sessions; a throttled request still answers alike.
SCENARIO("Reset emails to one address are throttled across sessions and answer alike",
         "[integration][email][password-reset]")
{
    if (!smtp_supported(RelayMode::cleartext))
    {
        SKIP(smtp_unsupported);
    }

    GIVEN("an account with an email address, and a relay")
    {
        auto const relay = MockSmtpRelay{RelayMode::cleartext};
        auto started = merovingian::homeserver::start_client_server(email_test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        relay.install(runtime);
        std::ignore = reset_fixture(runtime);

        WHEN("two requests with different client secrets, and a resend on the first session, come at once")
        {
            auto const first = request_code(runtime, std::string{alice_address}, "throttle_one", 1);
            auto const second = request_code(runtime, std::string{alice_address}, "throttle_two", 1);
            auto const resend = request_code(runtime, std::string{alice_address}, "throttle_one", 2);
            auto const code = reset_code_in(relay.delivered().front());
            std::this_thread::sleep_for(std::chrono::milliseconds{500});

            THEN("one email is sent, every request answers the same shape, the first session keeps its code and the "
                 "throttled new session has none")
            {
                REQUIRE(relay.connections() == 1U);
                for (auto const* result : {&first, &second, &resend})
                {
                    REQUIRE(result->response.status == 200U);
                    auto const body = parse_object(result->response.body);
                    REQUIRE(body.size() == 2U);
                    REQUIRE(string_member(body, "sid") != nullptr);
                    REQUIRE(string_member(body, "submit_url") != nullptr);
                }
                REQUIRE(first.response.body.size() == second.response.body.size());
                REQUIRE(sid_from(resend) == sid_from(first));
                // The throttled session holds no code of its own, so a wrong code fails it. (A code mailed to the
                // address is also good for the throttled session, ADR-0685;
                // test_password_reset_address_throttle_flow.cpp covers it.)
                REQUIRE(errcode_from(submit_code(runtime, sid_from(second), "throttle_two", "AAAAAAAA")) ==
                        "M_TOKEN_INCORRECT");
                // The throttled resend did not clear the first session's code or its attempts.
                REQUIRE(submit_code(runtime, sid_from(first), "throttle_one", code).response.status == 200U);
            }
        }
    }
}

// ADR-0481: the sends in flight are counted on their own, not against unrelated background tasks.
SCENARIO("Reset emails are not dropped while other background tasks fill the parked-futures list",
         "[integration][email][password-reset]")
{
    if (!smtp_supported(RelayMode::cleartext))
    {
        SKIP(smtp_unsupported);
    }

    GIVEN("a relay and twelve unrelated tasks parked in the runtime's background list")
    {
        auto const relay = MockSmtpRelay{RelayMode::cleartext};
        auto started = merovingian::homeserver::start_client_server(email_test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        relay.install(runtime);
        std::ignore = reset_fixture(runtime);
        auto gate = std::promise<void>{};
        auto const open = gate.get_future().share();
        // Opened on every exit, so a failed REQUIRE cannot leave the runtime waiting on the parked tasks.
        struct GateRelease final
        {
            std::promise<void>& promise;
            ~GateRelease()
            {
                try
                {
                    promise.set_value();
                }
                catch (std::future_error const&)
                {
                }
            }
        };
        auto const release = GateRelease{gate};
        {
            auto const lock = std::lock_guard{runtime.homeserver.orphan_futures_mutex_};
            for (auto index = 0; index < 12; ++index)
            {
                runtime.homeserver.orphan_futures_.push_back(std::async(std::launch::async, [open] {
                    open.wait();
                }));
            }
        }

        WHEN("a reset code is requested")
        {
            auto const sid = sid_from(request_code(runtime, std::string{alice_address}, "busy_secret", 1));
            auto const sessions = relay.delivered();

            THEN("the email is still sent")
            {
                REQUIRE_FALSE(sid.empty());
                REQUIRE(sessions.size() == 1U);
            }
        }
    }
}

// ADR-0481: a session names the account that held the address when the code was sent; it is checked again when
// the password is set.
SCENARIO("A password-reset session fails once the address has left the account", "[integration][email][password-reset]")
{
    if (!smtp_supported(RelayMode::cleartext))
    {
        SKIP(smtp_unsupported);
    }

    GIVEN("a validated reset session for an address on alice's account")
    {
        auto const relay = MockSmtpRelay{RelayMode::cleartext};
        auto started = merovingian::homeserver::start_client_server(email_test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        relay.install(runtime);
        auto const fixture = reset_fixture(runtime);
        auto const sid = sid_from(request_code(runtime, std::string{alice_address}, "stale_secret", 1));
        auto const code = reset_code_in(relay.delivered().front());
        REQUIRE(submit_code(runtime, sid, "stale_secret", code).response.status == 200U);

        WHEN("alice removes the address, and then it is bound again before the password is set")
        {
            REQUIRE(merovingian::database::delete_account_threepid(runtime.homeserver.database.persistent_store,
                                                                   "@alice:example.org", "email",
                                                                   std::string{alice_address}));
            auto const removed = reset_with(runtime, sid, "stale_secret", "BrandNewPass9!");
            auto binding = merovingian::database::PersistentThreePidBinding{};
            binding.user_id = "@alice:example.org";
            binding.medium = "email";
            binding.address = std::string{alice_address};
            binding.added_at_ms = 1700000000000U;
            binding.validated_at_ms = 1700000000000U;
            REQUIRE(
                merovingian::database::store_account_threepid(runtime.homeserver.database.persistent_store, binding));
            auto const rebound = reset_with(runtime, sid, "stale_secret", "BrandNewPass9!");

            THEN("the reset fails as an unvalidated session does, the session is consumed, and the password stands")
            {
                REQUIRE(removed.response.status == 401U);
                REQUIRE(removed.response.body.find("M_SESSION_NOT_VALIDATED") != std::string::npos);
                REQUIRE(rebound.response.status == 401U);
                REQUIRE(login_status(runtime, "CorrectHorse7!", "STALE") == 200U);
            }
        }
    }
}

namespace
{

constexpr auto flood_clients = 64;
constexpr auto flood_sessions_per_client = 16;

[[nodiscard]] auto post_json_from(ClientServerRuntime& runtime, std::string const& client, std::string const& target,
                                  std::string const& body) -> merovingian::homeserver::DispatchResult
{
    auto request = merovingian::homeserver::LocalHttpRequest{"POST", target, {}, body};
    request.remote_addr = client;
    return merovingian::homeserver::handle_client_server_request(runtime, request);
}

[[nodiscard]] auto request_code_from(ClientServerRuntime& runtime, std::string const& client,
                                     std::string const& address, std::string const& secret, int attempt)
    -> merovingian::homeserver::DispatchResult
{
    return post_json_from(runtime, client, "/_matrix/client/v3/account/password/email/requestToken",
                          R"({"client_secret":")" + secret + R"(","email":")" + address + R"(","send_attempt":)" +
                              std::to_string(attempt) + "}");
}

[[nodiscard]] auto submit_code_from(ClientServerRuntime& runtime, std::string const& client, std::string const& sid,
                                    std::string const& secret, std::string const& code)
    -> merovingian::homeserver::DispatchResult
{
    return post_json_from(runtime, client, std::string{reset_submit_path},
                          R"({"sid":")" + sid + R"(","client_secret":")" + secret + R"(","token":")" + code + R"("})");
}

// Opens as many reset sessions as the pool holds by default (1,024), from 64 clients and for addresses no account
// holds. Returns how many were answered 200.
[[nodiscard]] auto flood_reset_sessions(ClientServerRuntime& runtime, std::string const& name) -> int
{
    auto answered = 0;
    for (auto client = 0; client < flood_clients; ++client)
    {
        for (auto session = 0; session < flood_sessions_per_client; ++session)
        {
            auto const id = name + std::to_string(client) + "_" + std::to_string(session);
            auto const result = request_code_from(runtime, "198.51.100." + std::to_string(client + 1),
                                                  id + "@example.net", "flood_" + id, 1);
            answered += result.response.status == 200U ? 1 : 0;
        }
    }
    return answered;
}

} // namespace

// Security audit run-1 (ADR-0973): a session that leads nowhere never refuses one that can, and the answers still do
// not tell whether an address has an account (ADR-0481), also while the pool is full.
SCENARIO("Strangers who fill the pool of reset sessions stop nobody from resetting a password",
         "[integration][email][password-reset][security][reset-flood]")
{
    if (!smtp_supported(RelayMode::cleartext))
    {
        SKIP(smtp_unsupported);
    }

    GIVEN("an account with an email address, a relay, and a server whose pool of sessions strangers fill")
    {
        auto const relay = MockSmtpRelay{RelayMode::cleartext};
        auto started = merovingian::homeserver::start_client_server(email_test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        relay.install(runtime);
        std::ignore = reset_fixture(runtime);

        WHEN("the pool is full before the owner asks")
        {
            REQUIRE(flood_reset_sessions(runtime, "before") == flood_clients * flood_sessions_per_client);
            auto const owner = request_code_from(runtime, "203.0.113.9", std::string{alice_address}, "owner_secret", 1);

            THEN("the owner is answered 200, is mailed a code, and resets the password with it")
            {
                REQUIRE(owner.response.status == 200U);
                auto const sessions = relay.delivered();
                REQUIRE(sessions.size() == 1U);
                auto const sid = sid_from(owner);
                REQUIRE(submit_code_from(runtime, "203.0.113.9", sid, "owner_secret", reset_code_in(sessions.front()))
                            .response.status == 200U);
                REQUIRE(reset_with(runtime, sid, "owner_secret", "BrandNewPass9!").response.status == 200U);
            }
        }

        WHEN("the pool is filled over again after the owner asked")
        {
            auto const owner = request_code_from(runtime, "203.0.113.9", std::string{alice_address}, "owner_secret", 1);
            auto const code = reset_code_in(relay.delivered().front());
            REQUIRE(flood_reset_sessions(runtime, "after") == flood_clients * flood_sessions_per_client);

            THEN("the owner's session still takes the code and resets the password")
            {
                auto const sid = sid_from(owner);
                REQUIRE(submit_code_from(runtime, "203.0.113.9", sid, "owner_secret", code).response.status == 200U);
                // The proven session must outlive the next flood too, until the new password is set.
                REQUIRE(flood_reset_sessions(runtime, "last") > 0);
                REQUIRE(reset_with(runtime, sid, "owner_secret", "BrandNewPass9!").response.status == 200U);
            }
        }

        WHEN("an address with an account and one without are probed while the pool is full")
        {
            REQUIRE(flood_reset_sessions(runtime, "probe") == flood_clients * flood_sessions_per_client);
            // Each answer's status and body, or its length where the body holds a random session ID.
            auto const probe = [&runtime](std::string const& client, std::string const& address) {
                auto answers = std::vector<std::string>{};
                auto const requested = request_code_from(runtime, client, address, "probe_secret", 1);
                answers.push_back(std::to_string(requested.response.status) + "/" +
                                  std::to_string(requested.response.body.size()));
                for (auto attempt = 0; attempt < 6; ++attempt)
                {
                    auto const submitted =
                        submit_code_from(runtime, client, sid_from(requested), "probe_secret", "ZZZZZZZZ");
                    answers.push_back(std::to_string(submitted.response.status) + "/" + submitted.response.body);
                }
                // Asking for another mail with the same session must not tell the two apart either.
                auto const again = request_code_from(runtime, client, address, "probe_secret", 2);
                REQUIRE(sid_from(again) == sid_from(requested));
                auto const after = submit_code_from(runtime, client, sid_from(again), "probe_secret", "ZZZZZZZZ");
                answers.push_back(std::to_string(after.response.status) + "/" + after.response.body);
                return answers;
            };
            auto const known = probe("203.0.113.20", std::string{alice_address});
            auto const unknown = probe("203.0.113.21", "nobody@example.net");

            THEN("every answer is the same for both")
            {
                REQUIRE(known.front().starts_with("200/"));
                REQUIRE(known == unknown);
            }
        }

        WHEN("one client asks for more sessions than it may hold, the last for an address with an account")
        {
            // The client's own oldest session makes room for the newest one, and it is not told.
            auto statuses = std::vector<std::uint16_t>{};
            for (auto session = 0; session < flood_sessions_per_client; ++session)
            {
                statuses.push_back(request_code_from(runtime, "203.0.113.30",
                                                     "none" + std::to_string(session) + "@example.net",
                                                     "cap_" + std::to_string(session), 1)
                                       .response.status);
            }
            auto const last = request_code_from(runtime, "203.0.113.30", std::string{alice_address}, "cap_owner", 1);

            THEN("every request is answered 200 and the last one's code works")
            {
                REQUIRE(statuses == std::vector<std::uint16_t>(flood_sessions_per_client, 200U));
                REQUIRE(last.response.status == 200U);
                auto const code = reset_code_in(relay.delivered().front());
                REQUIRE(submit_code_from(runtime, "203.0.113.30", sid_from(last), "cap_owner", code).response.status ==
                        200U);
            }
        }
    }
}

// Security audit run-1 (ADR-0973): a mailed code belongs to the address, so a stranger who uses up the tries of the
// session that asked for it takes nothing from the owner.
SCENARIO("A stranger's wrong codes do not void the code mailed to the owner",
         "[integration][email][password-reset][security][reset-void]")
{
    if (!smtp_supported(RelayMode::cleartext))
    {
        SKIP(smtp_unsupported);
    }

    GIVEN("a stranger whose request mailed the code, and the owner who asked within the same minute")
    {
        auto const relay = MockSmtpRelay{RelayMode::cleartext};
        auto started = merovingian::homeserver::start_client_server(email_test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        relay.install(runtime);
        std::ignore = reset_fixture(runtime);
        auto const stranger =
            request_code_from(runtime, "198.51.100.7", std::string{alice_address}, "stranger_secret", 1);
        auto const code = reset_code_in(relay.delivered().front());
        auto const owner = request_code_from(runtime, "203.0.113.9", std::string{alice_address}, "owner_secret", 1);

        WHEN("the stranger submits wrong codes until the session is over, and keeps opening more")
        {
            auto last = merovingian::homeserver::DispatchResult{};
            for (auto attempt = 0; attempt < 6; ++attempt)
            {
                last = submit_code_from(runtime, "198.51.100.7", sid_from(stranger), "stranger_secret", "ZZZZZZZZ");
            }
            for (auto session = 0; session < 3; ++session)
            {
                auto const secret = "stranger_more_" + std::to_string(session);
                auto const more = request_code_from(runtime, "198.51.100.7", std::string{alice_address}, secret, 1);
                for (auto attempt = 0; attempt < 3; ++attempt)
                {
                    std::ignore = submit_code_from(runtime, "198.51.100.7", sid_from(more), secret, "ZZZZZZZZ");
                }
            }

            THEN("the stranger's session is over and the owner resets the password with the mailed code")
            {
                REQUIRE(errcode_from(last) == "M_SESSION_EXPIRED");
                REQUIRE(
                    submit_code_from(runtime, "203.0.113.9", sid_from(owner), "owner_secret", code).response.status ==
                    200U);
                REQUIRE(reset_with(runtime, sid_from(owner), "owner_secret", "BrandNewPass9!").response.status == 200U);
            }
        }
    }
}
