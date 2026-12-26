// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// ADR-0970: a client that does not read its response costs a place among the parked connections, and no thread of any
// pool. Every scenario runs a real listener on loopback. "Another client" connects from another 127.0.0.0/8 address;
// a host without those aliases skips the scenarios that need them.

#include "../support/InMemoryDatabaseConfig.hpp"
#include "../support/MasterKey.hpp"
#include "../support/RegistrationToken.hpp"
#include "../support/ScopedThreadJoin.hpp"
#include "../support/TempDirectory.hpp"
#include "../support/TlsMockServer.hpp"
#include "BoundedConnect.hpp"
#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/DatabaseBackend.hpp"
#include "merovingian/config/DatabaseConfig.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/core/FileDescriptor.hpp"
#include "merovingian/homeserver/AuthService.hpp"
#include "merovingian/homeserver/ClientServerClock.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/HttpConnectionDispatcher.hpp"
#include "merovingian/homeserver/HttpServeStats.hpp"
#include "merovingian/homeserver/HttpServeTuning.hpp"
#include "merovingian/homeserver/HttpServer.hpp"
#include "merovingian/homeserver/LocalHttpRouter.hpp"
#include "merovingian/homeserver/Tls.hpp"
#include "merovingian/net/ShutdownSignal.hpp"
#include "merovingian/net/TcpAcceptor.hpp"
#include "merovingian/net/ThreadPool.hpp"

#include <arpa/inet.h>
#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <netinet/in.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace
{

using namespace std::chrono_literals;
using merovingian::core::FileDescriptor;
namespace config = merovingian::config;
namespace hs = merovingian::homeserver;
namespace net = merovingian::net;

constexpr auto pool_size = std::size_t{4U};
// More than the kernel holds for one connection, so the server cannot write all of it to a client that does not read.
constexpr auto file_bytes = std::size_t{12U} * 1024U * 1024U;
constexpr auto versions_request = std::string_view{"GET /_matrix/client/versions HTTP/1.1\r\nHost: localhost\r\n\r\n"};

[[nodiscard]] auto server_config(config::DatabaseConfig database, config::ServerConfig server = {}) -> config::Config
{
    auto security = config::SecurityConfig{};
    security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
    merovingian::tests::enable_token_registration(security);
    security.media.remote_fetch_enabled = true;
    security.media.remote_fetch_media_policy = "allow";
    return {std::move(server), config::ListenersConfig{},        std::move(database),
            security,          config::ClientRateLimitsConfig{}, config::LogModulesConfig{}};
}

// Text whose bytes differ from place to place, so that a part sent twice or left out shows.
[[nodiscard]] auto large_text() -> std::string
{
    auto text = std::string(file_bytes, 'a');
    for (auto index = std::size_t{0U}; index < text.size(); ++index)
    {
        text[index] = (index % 80U == 79U) ? '\n' : static_cast<char>('a' + (((index / 80U) + index) % 26U));
    }
    return text;
}

// A signed-in user who has uploaded `text`, and the request that downloads it.
struct Download final
{
    std::string token{};
    std::string request{};
};

[[nodiscard]] auto upload(hs::ClientServerRuntime& runtime, std::string const& text) -> Download
{
    runtime.rate_limit_engine.reset();
    REQUIRE(hs::bootstrap_admin_user(runtime.homeserver, "alice", "CorrectHorse7!").ok);
    auto const login = hs::login_local_user_by_id(runtime.homeserver, "@alice:example.org", "DEVICE1");
    REQUIRE(login.ok);
    auto const uploaded = hs::handle_local_http_request(
        runtime.homeserver, {"POST", "/_matrix/media/v3/upload", login.value, "text/plain|text/plain|clean|" + text});
    REQUIRE(uploaded.status == 200U);
    auto constexpr prefix = std::string_view{"mxc://example.org/"};
    REQUIRE(uploaded.body.starts_with(prefix));
    auto const rest = std::string_view{uploaded.body}.substr(prefix.size());
    return {login.value, "GET /_matrix/client/v1/media/download/example.org/" +
                             std::string{rest.substr(0U, rest.find('|'))} +
                             " HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer " + login.value + "\r\n\r\n"};
}

[[nodiscard]] auto address_of(char const* address, std::uint16_t port) -> sockaddr_in
{
    auto out = sockaddr_in{};
    out.sin_family = AF_INET;
    out.sin_port = htons(port);
    REQUIRE(::inet_pton(AF_INET, address, &out.sin_addr) == 1);
    return out;
}

// Whether this host has the loopback addresses the scenarios give their clients.
[[nodiscard]] auto other_clients_available() -> bool
{
    auto const socket = FileDescriptor{::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)};
    auto const local = address_of("127.0.0.6", 0U);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    return ::bind(socket.get(), reinterpret_cast<sockaddr const*>(&local), sizeof(local)) == 0;
}

// Connects from `source`, with a small receive buffer: what the client does not read stays with the server. A read or
// write that waits 30 s fails, so a scenario cannot hang.
[[nodiscard]] auto connect_from(char const* source, std::uint16_t port) -> FileDescriptor
{
    auto socket = FileDescriptor{::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)};
    REQUIRE(socket.get() >= 0);
    auto const receive_bytes = int{16384};
    REQUIRE(::setsockopt(socket.get(), SOL_SOCKET, SO_RCVBUF, &receive_bytes, sizeof(receive_bytes)) == 0);
    auto const timeout = timeval{30, 0};
    REQUIRE(::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
    REQUIRE(::setsockopt(socket.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0);
    auto const local = address_of(source, 0U);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    REQUIRE(::bind(socket.get(), reinterpret_cast<sockaddr const*>(&local), sizeof(local)) == 0);
    auto const remote = address_of("127.0.0.1", port);
    REQUIRE(
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        merovingian::tests::connect_within(socket.get(), *reinterpret_cast<sockaddr const*>(&remote), sizeof(remote)));
    return socket;
}

[[nodiscard]] auto send_all(int fd, std::string_view data) -> bool
{
    while (!data.empty())
    {
        auto const sent = ::send(fd, data.data(), data.size(), MSG_NOSIGNAL);
        if (sent <= 0)
        {
            return false;
        }
        data.remove_prefix(static_cast<std::size_t>(sent));
    }
    return true;
}

// Sends `request` from `source` and waits for the first byte of the answer, which stays unread, and then for the
// server to have filled the socket.
[[nodiscard]] auto leave_unread(char const* source, std::uint16_t port, std::string_view request) -> FileDescriptor
{
    auto socket = connect_from(source, port);
    REQUIRE(send_all(socket.get(), request));
    auto byte = char{};
    REQUIRE(::recv(socket.get(), &byte, 1U, MSG_PEEK) == 1);
    std::this_thread::sleep_for(100ms);
    return socket;
}

// Reads one response with a Content-Length through `read`; short when the connection ends or the time runs out.
template <typename Read>
[[nodiscard]] auto read_response_with(Read read) -> std::string
{
    auto response = std::string{};
    auto buffer = std::vector<char>(std::size_t{64U} * 1024U);
    auto expected = std::string::npos;
    while (response.size() < expected)
    {
        // Never into the next response of the connection.
        auto const room = expected == std::string::npos ? std::size_t{1U} : expected - response.size();
        auto const count = read(buffer.data(), std::min(buffer.size(), room));
        if (count <= 0)
        {
            break;
        }
        response.append(buffer.data(), static_cast<std::size_t>(count));
        if (expected == std::string::npos && response.ends_with("\r\n\r\n"))
        {
            auto constexpr name = std::string_view{"\r\nContent-Length: "};
            auto const at = response.find(name);
            REQUIRE(at != std::string::npos);
            expected = response.size() + std::stoul(response.substr(at + name.size()));
        }
    }
    return response;
}

[[nodiscard]] auto read_response(int fd) -> std::string
{
    return read_response_with([fd](char* data, std::size_t size) {
        return ::recv(fd, data, size, 0);
    });
}

[[nodiscard]] auto body_of(std::string const& response) -> std::string
{
    auto const end = response.find("\r\n\r\n");
    return end == std::string::npos ? std::string{} : response.substr(end + 4U);
}

struct TimedAnswer final
{
    std::string response{};
    std::chrono::milliseconds elapsed{0};
};

[[nodiscard]] auto timed_answer(char const* source, std::uint16_t port, std::string_view request) -> TimedAnswer
{
    auto const started = std::chrono::steady_clock::now();
    auto const socket = connect_from(source, port);
    REQUIRE(send_all(socket.get(), request));
    auto response = read_response(socket.get());
    return {std::move(response),
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started)};
}

// What main.cpp runs: one dispatcher over a request pool, a sync pool and a media fetch pool of two threads each, and a
// listener on a loopback port. Stopped on every exit path, a failed REQUIRE included.
class Server final
{
public:
    explicit Server(hs::ClientServerRuntime& runtime, hs::HttpServeTuning const& tuning = {},
                    hs::TlsServerContext* tls = nullptr)
        : m_dispatcher{runtime, m_stats, m_pool, &m_sync_pool, tuning, &m_media_pool}
    {
        REQUIRE(m_acceptor.bind("127.0.0.1", 0U).ok);
        REQUIRE(m_dispatcher.start());
        m_thread = std::thread{[this, tls] {
            if (tls != nullptr)
            {
                hs::serve_tls_http(*tls, m_acceptor, m_dispatcher, m_shutdown, hs::HttpDispatchMode::client_server);
                return;
            }
            hs::serve_http(m_acceptor, m_dispatcher, m_shutdown, hs::HttpDispatchMode::client_server);
        }};
    }
    Server(Server const&) = delete;
    auto operator=(Server const&) -> Server& = delete;
    Server(Server&&) = delete;
    auto operator=(Server&&) -> Server& = delete;
    ~Server()
    {
        std::ignore = stop();
    }

    [[nodiscard]] auto port() const noexcept -> std::uint16_t
    {
        return m_acceptor.bound_port();
    }

    // Stops all of it in the order main.cpp does, and returns how long that took.
    auto stop() -> std::chrono::milliseconds
    {
        auto const started = std::chrono::steady_clock::now();
        m_shutdown.fire();
        if (m_thread.joinable())
        {
            m_thread.join();
        }
        m_dispatcher.request_stop();
        m_pool.request_stop();
        m_sync_pool.request_stop();
        m_media_pool.request_stop();
        return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started);
    }

private:
    net::TcpAcceptor m_acceptor{};
    net::ShutdownSignal m_shutdown{};
    hs::HttpServeStats m_stats{};
    net::ThreadPool m_pool{pool_size};
    net::ThreadPool m_sync_pool{2U};
    net::ThreadPool m_media_pool{2U};
    hs::HttpConnectionDispatcher m_dispatcher;
    std::thread m_thread{};
};

struct SslContextDeleter final
{
    auto operator()(SSL_CTX* context) const noexcept -> void
    {
        SSL_CTX_free(context);
    }
};

struct SslDeleter final
{
    auto operator()(SSL* connection) const noexcept -> void
    {
        SSL_free(connection);
    }
};

} // namespace

SCENARIO("Clients at several addresses that do not read their responses hold no request thread",
         "[unread-response][homeserver][http][integration][security][adr-0970]")
{
    GIVEN("a request pool of four threads, one for each client, and a file larger than a socket holds")
    {
        if (!other_clients_available())
        {
            SKIP("this host has no loopback addresses beside 127.0.0.1");
        }
        auto started = hs::start_client_server(server_config(merovingian::tests::in_memory_database_config()));
        REQUIRE(started.started);
        auto const file = upload(started.runtime, large_text());
        auto server = Server{started.runtime};

        WHEN("more clients than the pool has threads download it and read nothing")
        {
            auto unread = std::vector<FileDescriptor>{};
            for (auto const* source : {"127.0.0.1", "127.0.0.3", "127.0.0.4", "127.0.0.5", "127.0.0.6"})
            {
                // From the fifth on, the server without the fix has no thread left to answer with.
                auto socket = connect_from(source, server.port());
                REQUIRE(send_all(socket.get(), file.request));
                unread.push_back(std::move(socket));
            }
            std::this_thread::sleep_for(1500ms);
            auto const other = timed_answer("127.0.0.2", server.port(), versions_request);

            THEN("another client is answered at once")
            {
                REQUIRE(other.response.starts_with("HTTP/1.1 200"));
                REQUIRE(other.elapsed < 2000ms);
            }
        }
    }
}

SCENARIO("Clients of a trusted proxy that do not read their responses hold no request thread",
         "[unread-response][homeserver][http][integration][security][adr-0970]")
{
    GIVEN("a trusted proxy, which the share of one client does not bind")
    {
        auto server_section = config::ServerConfig{};
        server_section.trusted_proxies = {"127.0.0.1"};
        auto started =
            hs::start_client_server(server_config(merovingian::tests::in_memory_database_config(), server_section));
        REQUIRE(started.started);
        auto const file = upload(started.runtime, large_text());
        auto server = Server{started.runtime};

        WHEN("as many downloads as the pool has threads are left unread, and one more request comes")
        {
            auto unread = std::vector<FileDescriptor>{};
            for (auto count = std::size_t{0U}; count < pool_size; ++count)
            {
                unread.push_back(leave_unread("127.0.0.1", server.port(), file.request));
            }
            auto const other = timed_answer("127.0.0.1", server.port(), versions_request);

            THEN("it is answered at once")
            {
                REQUIRE(other.response.starts_with("HTTP/1.1 200"));
                REQUIRE(other.elapsed < 2000ms);
            }
        }
    }
}

SCENARIO("A client that comes back to its response gets every byte, and its connection is kept",
         "[unread-response][homeserver][http][integration][adr-0970]")
{
    // A body in memory, and one that is read from the database in chunks.
    auto const streamed = GENERATE(false, true);

    GIVEN("a file larger than a socket holds, " + std::string{streamed ? "streamed" : "in memory"})
    {
        auto const path = merovingian::tests::unique_temporary_path("unread-response", ".sqlite3");
        auto database = merovingian::tests::in_memory_database_config();
        if (streamed)
        {
            database.backend = config::DatabaseBackend::sqlite;
            database.sqlite_path = path.string();
        }
        auto started = hs::start_client_server(server_config(database));
        REQUIRE(started.started);
        auto const text = large_text();
        auto const file = upload(started.runtime, text);

        WHEN("a client pipelines two requests, reads nothing for a second, and then reads")
        {
            auto server = Server{started.runtime};
            auto const socket = leave_unread("127.0.0.1", server.port(), file.request + std::string{versions_request});
            std::this_thread::sleep_for(1000ms);
            auto const first = read_response(socket.get());
            auto const second = read_response(socket.get());

            THEN("the file is whole, and the second answer follows on the same connection")
            {
                REQUIRE(first.starts_with("HTTP/1.1 200"));
                REQUIRE(first.find("Connection: keep-alive") != std::string::npos);
                REQUIRE((body_of(first) == text));
                REQUIRE(second.starts_with("HTTP/1.1 200"));
                REQUIRE(second.find("\"versions\"") != std::string::npos);
            }
        }

        WHEN("a client does the same over TLS")
        {
            auto const certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
            auto tls = hs::make_tls_server_context(certificate.certificate_file, certificate.private_key_file);
            REQUIRE(tls.ok());
            auto server = Server{started.runtime, {}, tls.context.has_value() ? &*tls.context : nullptr};
            auto context = std::unique_ptr<SSL_CTX, SslContextDeleter>{SSL_CTX_new(TLS_client_method())};
            REQUIRE(context != nullptr);
            SSL_CTX_set_verify(context.get(), SSL_VERIFY_NONE, nullptr);
            auto const socket = connect_from("127.0.0.1", server.port());
            auto const client = std::unique_ptr<SSL, SslDeleter>{SSL_new(context.get())};
            REQUIRE(client != nullptr);
            REQUIRE(SSL_set_fd(client.get(), socket.get()) == 1);
            REQUIRE(SSL_connect(client.get()) == 1);
            auto const requests = file.request + std::string{versions_request};
            REQUIRE(SSL_write(client.get(), requests.data(), static_cast<int>(requests.size())) ==
                    static_cast<int>(requests.size()));
            std::this_thread::sleep_for(1500ms);
            auto const read = [&client](char* data, std::size_t size) {
                return static_cast<std::ptrdiff_t>(SSL_read(client.get(), data, static_cast<int>(size)));
            };
            auto const first = read_response_with(read);
            auto const second = read_response_with(read);

            THEN("the file is whole, and the second answer follows on the same connection")
            {
                REQUIRE(first.starts_with("HTTP/1.1 200"));
                REQUIRE((body_of(first) == text));
                REQUIRE(second.starts_with("HTTP/1.1 200"));
                REQUIRE(second.find("\"versions\"") != std::string::npos);
            }
        }

        std::filesystem::remove(path);
    }
}

SCENARIO("A response the client stops reading is given up after the stall time",
         "[unread-response][homeserver][http][integration][security][adr-0970]")
{
    GIVEN("a server that waits 500 ms for a client to read on")
    {
        auto started = hs::start_client_server(server_config(merovingian::tests::in_memory_database_config()));
        REQUIRE(started.started);
        auto const file = upload(started.runtime, large_text());
        auto tuning = hs::HttpServeTuning{};
        tuning.response_stall_timeout = 500ms;
        auto server = Server{started.runtime, tuning};

        WHEN("a client reads nothing for longer than that")
        {
            auto const socket = leave_unread("127.0.0.1", server.port(), file.request);
            std::this_thread::sleep_for(1500ms);
            auto const response = read_response(socket.get());

            THEN("the connection has been closed in the middle of the response")
            {
                REQUIRE(response.starts_with("HTTP/1.1 200"));
                REQUIRE(body_of(response).size() < file_bytes);
            }
        }
    }
}

SCENARIO("The client with the most unread responses loses one when they fill their budget",
         "[unread-response][homeserver][http][integration][security][adr-0970]")
{
    GIVEN("a budget with room for three of the responses, and a client that has left three unread")
    {
        if (!other_clients_available())
        {
            SKIP("this host has no loopback addresses beside 127.0.0.1");
        }
        auto started = hs::start_client_server(server_config(merovingian::tests::in_memory_database_config()));
        REQUIRE(started.started);
        auto const text = large_text();
        auto const file = upload(started.runtime, text);
        auto tuning = hs::HttpServeTuning{};
        tuning.parked_response_bytes = (3U * file_bytes) + (file_bytes / 2U);
        auto server = Server{started.runtime, tuning};
        auto greedy = std::vector<FileDescriptor>{};
        for (auto count = 0; count < 3; ++count)
        {
            greedy.push_back(leave_unread("127.0.0.1", server.port(), file.request));
        }

        WHEN("another client leaves one unread, and then all of them read")
        {
            auto const modest = leave_unread("127.0.0.2", server.port(), file.request);
            auto whole = std::size_t{0U};
            for (auto const& socket : greedy)
            {
                whole += body_of(read_response(socket.get())) == text ? 1U : 0U;
            }
            auto const response = read_response(modest.get());

            THEN("the first client has lost one of its responses, and the other one none")
            {
                REQUIRE(whole == 2U);
                REQUIRE((body_of(response) == text));
            }
        }

        WHEN("the same client leaves a fourth unread")
        {
            auto const fourth = leave_unread("127.0.0.1", server.port(), file.request);
            auto const response = read_response(fourth.get());
            auto whole = std::size_t{0U};
            for (auto const& socket : greedy)
            {
                whole += body_of(read_response(socket.get())) == text ? 1U : 0U;
            }

            THEN("that one is given up, and the three keep their places")
            {
                REQUIRE(body_of(response).size() < file_bytes);
                REQUIRE(whole == 3U);
            }
        }
    }
}

SCENARIO("Clients that do not read what a long-poll answers hold no thread of the sync pool",
         "[unread-response][sync][homeserver][http][integration][security][adr-0970]")
{
    GIVEN("a sync pool of two threads and three users, two of whom wait in a long-poll and will not read")
    {
        auto started = hs::start_client_server(server_config(merovingian::tests::in_memory_database_config()));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        runtime.rate_limit_engine.reset();
        struct User final
        {
            std::string id{};
            std::string token{};
        };
        auto users = std::vector<User>{};
        for (auto const* name : {"alice", "bob", "carol"})
        {
            auto const user = hs::register_local_user(runtime.homeserver, name, "CorrectHorse7!",
                                                      merovingian::tests::registration_token);
            REQUIRE(user.ok);
            auto const login = hs::login_local_user_by_id(runtime.homeserver, user.value, "DEVICE1");
            REQUIRE(login.ok);
            users.push_back({user.value, login.value});
        }
        auto server = Server{runtime};
        auto const start_long_poll = [&](User const& user) {
            auto const sync = hs::handle_client_server_request(
                runtime, {"GET", "/_matrix/client/v3/sync?timeout=0&set_presence=offline", user.token, {}});
            REQUIRE(sync.response.status == 200U);
            auto constexpr marker = std::string_view{R"("next_batch":")"};
            auto const at = sync.response.body.find(marker);
            REQUIRE(at != std::string::npos);
            auto const start = at + marker.size();
            auto const since = sync.response.body.substr(start, sync.response.body.find('"', start) - start);
            auto socket = connect_from("127.0.0.1", server.port());
            REQUIRE(send_all(socket.get(), "GET /_matrix/client/v3/sync?since=" + since +
                                               "&timeout=60000&set_presence=offline HTTP/1.1\r\nHost: localhost\r\n"
                                               "Authorization: Bearer " +
                                               user.token + "\r\n\r\n"));
            return socket;
        };
        auto const wait_until_parked = [&runtime](std::size_t polls) {
            auto const deadline = std::chrono::steady_clock::now() + 5s;
            while (runtime.sync_notifier->parking().parked() != polls && std::chrono::steady_clock::now() < deadline)
            {
                std::this_thread::sleep_for(10ms);
            }
            return runtime.sync_notifier->parking().parked() == polls;
        };
        auto const put = [&runtime](User const& user, std::string const& type, std::size_t bytes) {
            return hs::handle_client_server_request(
                       runtime, {"PUT", "/_matrix/client/v3/user/" + user.id + "/account_data/" + type, user.token,
                                 R"({"k":")" + std::string(bytes, 'x') + "\"}"})
                .response.status;
        };
        auto sockets = std::vector<FileDescriptor>{};
        sockets.push_back(start_long_poll(users[0]));
        sockets.push_back(start_long_poll(users[1]));
        REQUIRE(wait_until_parked(2U));

        WHEN("each of the two is woken with an answer larger than a socket holds")
        {
            {
                // The first write wakes both polls. The lock of the runtime keeps them from running before the last
                // one is in, so each answer holds all of its user's data.
                auto const guard = std::unique_lock{runtime.homeserver.mutex};
                for (auto index = 0; index < 30; ++index)
                {
                    REQUIRE(put(users[0], "org.pad" + std::to_string(index), 250000U) == 200U);
                    REQUIRE(put(users[1], "org.pad" + std::to_string(index), 250000U) == 200U);
                }
            }
            for (auto const& socket : sockets)
            {
                auto byte = char{};
                REQUIRE(::recv(socket.get(), &byte, 1U, MSG_PEEK) == 1);
            }

            THEN("a long-poll of the third user is served, woken and answered at once")
            {
                auto const third = start_long_poll(users[2]);
                REQUIRE(wait_until_parked(1U));
                auto const woken = std::chrono::steady_clock::now();
                REQUIRE(put(users[2], "org.example.small", 10U) == 200U);
                auto const answer = read_response(third.get());
                auto const elapsed = std::chrono::steady_clock::now() - woken;
                REQUIRE(answer.starts_with("HTTP/1.1 200"));
                REQUIRE(answer.find("org.example.small") != std::string::npos);
                REQUIRE(elapsed < 3000ms);
            }
        }
    }
}

SCENARIO("Clients that do not read a file fetched from another server hold no thread of the media pool",
         "[unread-response][media][remote][homeserver][http][integration][security][adr-0970]")
{
    GIVEN("a media pool of two threads and another server with two large files and a small one")
    {
        auto const certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto tls = hs::make_tls_server_context(certificate.certificate_file, certificate.private_key_file);
        REQUIRE(tls.ok());
        auto acceptor = net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto started = hs::start_client_server(server_config(merovingian::tests::in_memory_database_config()));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        runtime.rate_limit_engine.reset();
        runtime.homeserver.media_repository.config.private_address_fetches_blocked = false;
        runtime.homeserver.test_forced_outbound_resolution["peer.example.org"] = {
            "localhost", acceptor.bound_port(), {"127.0.0.1"}, certificate.certificate_pem};
        auto const user = hs::register_local_user(runtime.homeserver, "alice", "CorrectHorse7!",
                                                  merovingian::tests::registration_token);
        REQUIRE(user.ok);
        auto const login = hs::login_local_user_by_id(runtime.homeserver, user.value, "DEVICE1");
        REQUIRE(login.ok);
        auto const answer_with = [](std::string const& text) {
            auto const parts =
                "--b\r\nContent-Type: application/json\r\n\r\n{}\r\n--b\r\nContent-Type: text/plain\r\n\r\n" + text +
                "\r\n--b--\r\n";
            return "HTTP/1.1 200 OK\r\nContent-Type: multipart/mixed; boundary=b\r\nConnection: close\r\n"
                   "Content-Length: " +
                   std::to_string(parts.size()) + "\r\n\r\n" + parts;
        };
        auto const responses = std::vector<std::pair<std::string, std::string>>{
            {"/media/download/one",   answer_with(large_text())      },
            {"/media/download/two",   answer_with(large_text() + "2")},
            {"/media/download/three", answer_with("three")           }
        };
        auto origin = std::thread{[&]() {
            merovingian::tests::tls_mock::run_path_dispatch_tls_server(acceptor, *tls.context, responses);
        }};
        auto const joined = merovingian::tests::tls_mock::ScopedThreadJoin{origin};
        auto server = Server{runtime};
        auto const request = [&login](std::string_view media_id) {
            return "GET /_matrix/client/v1/media/download/peer.example.org/" + std::string{media_id} +
                   " HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer " + login.value + "\r\n\r\n";
        };

        WHEN("the two large ones are downloaded and left unread, and then the small one")
        {
            auto const first = leave_unread("127.0.0.1", server.port(), request("one"));
            auto const second = leave_unread("127.0.0.1", server.port(), request("two"));
            auto const third = timed_answer("127.0.0.1", server.port(), request("three"));

            THEN("the small one is fetched and sent at once")
            {
                REQUIRE(third.response.starts_with("HTTP/1.1 200"));
                REQUIRE(body_of(third.response) == "three");
                REQUIRE(third.elapsed < 5000ms);
            }
        }
    }
}

SCENARIO("A server with unread responses stops promptly", "[unread-response][homeserver][http][integration][adr-0970]")
{
    GIVEN("three responses that their client does not read")
    {
        auto started = hs::start_client_server(server_config(merovingian::tests::in_memory_database_config()));
        REQUIRE(started.started);
        auto const file = upload(started.runtime, large_text());
        auto server = Server{started.runtime};
        auto unread = std::vector<FileDescriptor>{};
        for (auto count = 0; count < 3; ++count)
        {
            unread.push_back(leave_unread("127.0.0.1", server.port(), file.request));
        }

        WHEN("the server is stopped")
        {
            auto const elapsed = server.stop();

            THEN("it does not wait for them, and each connection is closed")
            {
                REQUIRE(elapsed < 5000ms);
                for (auto const& socket : unread)
                {
                    REQUIRE(body_of(read_response(socket.get())).size() < file_bytes);
                }
            }
        }
    }
}
