// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// IPC channel unit tests — exercises the encrypted framing and request/response
// protocol using a real AF_UNIX socketpair (no mocking).
//
// Spec: the IPC channel is an internal transport layer with no Matrix spec
// counterpart. Tests focus on correctness of the encryption handshake, frame
// delivery, request/response pairing, and graceful shutdown.

#include "merovingian/core/FileDescriptor.hpp"
#include "merovingian/core/ParseMemoryGate.hpp"
#include "merovingian/core/ParseMemoryPermit.hpp"
#include "merovingian/crypto/IpcAuthKey.hpp"
#include "merovingian/federation/InboundIngestion.hpp"
#include "merovingian/homeserver/LocalHttpRequest.hpp"
#include "merovingian/homeserver/WorkerPool.hpp"
#include "merovingian/ipc/IpcChannel.hpp"
#include "merovingian/ipc/FederationIpcFrames.hpp"
#include "merovingian/net/ThreadPool.hpp"

#include <catch2/catch_test_macros.hpp>
#include <fcntl.h>
#include <sodium.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <future>
#include <latch>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <vector>

namespace
{

struct SocketPair final
{
    merovingian::core::FileDescriptor server_fd{};
    merovingian::core::FileDescriptor client_fd{};
};

[[nodiscard]] auto make_socketpair() -> SocketPair
{
    auto fds = std::array<int, 2>{-1, -1};
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds.data()) == 0);
    return {merovingian::core::FileDescriptor{fds[0]}, merovingian::core::FileDescriptor{fds[1]}};
}

// Constructs a server and client IpcChannel concurrently (required because the
// constructor performs a blocking key exchange handshake — sequential construction
// deadlocks).
struct ChannelPair final
{
    std::unique_ptr<merovingian::ipc::IpcChannel> server{};
    std::unique_ptr<merovingian::ipc::IpcChannel> client{};
};

// Derive a deterministic IpcAuthKey from fixed test material so both sides of
// a test channel pair share the same authenticated-handshake key without
// touching the filesystem.
[[nodiscard]] auto make_test_auth_key(std::string_view seed = "ipc-auth-test-key") -> merovingian::crypto::IpcAuthKey
{
    auto const key = merovingian::crypto::derive_ipc_auth_key(
        std::span<std::uint8_t const>{reinterpret_cast<std::uint8_t const*>(seed.data()), seed.size()});
    REQUIRE(key.has_value());
    return *key;
}

// Extract a JSON string value for `key`. Returns empty on failure.
[[nodiscard]] auto json_get_str(std::string_view json, std::string_view key) -> std::string
{
    auto const search = std::string{"\""} + std::string{key} + "\":\"";
    auto const pos = json.find(search);
    if (pos == std::string_view::npos)
    {
        return {};
    }
    auto i = pos + search.size();
    auto result = std::string{};
    while (i < json.size())
    {
        auto const ch = json[i];
        if (ch == '\"')
        {
            break;
        }
        if (ch == '\\' && i + 1 < json.size())
        {
            ++i;
            switch (json[i])
            {
            case '\"':
                result += '\"';
                break;
            case '\\':
                result += '\\';
                break;
            case 'b':
                result += '\b';
                break;
            case 'f':
                result += '\f';
                break;
            case 'n':
                result += '\n';
                break;
            case 'r':
                result += '\r';
                break;
            case 't':
                result += '\t';
                break;
            default:
                result += json[i];
                break;
            }
        }
        else
        {
            result += ch;
        }
        ++i;
    }
    return result;
}

[[nodiscard]] auto make_channel_pair(std::uint32_t max_frame_bytes = 0U) -> ChannelPair
{
    auto [server_fd, client_fd] = make_socketpair();

    auto pair = ChannelPair{};
    auto server_ex = std::exception_ptr{};
    auto client_ex = std::exception_ptr{};

    // Both sides must share the same IpcAuthKey for the authenticated handshake.
    auto const auth_key = make_test_auth_key();

    auto t1 = std::thread{[&]() {
        try
        {
            pair.server = std::make_unique<merovingian::ipc::IpcChannel>(
                std::move(server_fd), merovingian::ipc::IpcChannel::Role::server, auth_key, max_frame_bytes);
        }
        catch (...)
        {
            server_ex = std::current_exception();
        }
    }};
    auto t2 = std::thread{[&]() {
        try
        {
            pair.client = std::make_unique<merovingian::ipc::IpcChannel>(
                std::move(client_fd), merovingian::ipc::IpcChannel::Role::client, auth_key, max_frame_bytes);
        }
        catch (...)
        {
            client_ex = std::current_exception();
        }
    }};
    t1.join();
    t2.join();

    REQUIRE(server_ex == nullptr);
    REQUIRE(client_ex == nullptr);
    REQUIRE(pair.server != nullptr);
    REQUIRE(pair.client != nullptr);
    return pair;
}

// Construct a server and client with MISMATCHED IpcAuthKeys. Used to prove the
// authenticated handshake fails closed: construction must throw rather than
// silently establishing an unauthenticated channel.
[[nodiscard]] auto make_mismatched_channel_pair() -> std::pair<std::exception_ptr, std::exception_ptr>
{
    auto [server_fd, client_fd] = make_socketpair();
    auto server_ex = std::exception_ptr{};
    auto client_ex = std::exception_ptr{};
    auto server_ptr = std::unique_ptr<merovingian::ipc::IpcChannel>{};
    auto client_ptr = std::unique_ptr<merovingian::ipc::IpcChannel>{};
    auto const server_key = make_test_auth_key("server-only-key");
    auto const client_key = make_test_auth_key("client-only-key");

    auto t1 = std::thread{[&]() {
        try
        {
            server_ptr = std::make_unique<merovingian::ipc::IpcChannel>(
                std::move(server_fd), merovingian::ipc::IpcChannel::Role::server, server_key);
        }
        catch (...)
        {
            server_ex = std::current_exception();
        }
    }};
    auto t2 = std::thread{[&]() {
        try
        {
            client_ptr = std::make_unique<merovingian::ipc::IpcChannel>(
                std::move(client_fd), merovingian::ipc::IpcChannel::Role::client, client_key);
        }
        catch (...)
        {
            client_ex = std::current_exception();
        }
    }};
    t1.join();
    t2.join();
    return {server_ex, client_ex};
}

} // namespace

SCENARIO("frame_bytes_for_response_cap sizes the frame off the base64-encoded response, not the raw body",
         "[ipc][channel][framing]")
{
    GIVEN("the default 16 MiB OutboundCall response cap")
    {
        WHEN("the frame budget is computed")
        {
            auto const frame_bytes = merovingian::ipc::frame_bytes_for_response_cap(16U * 1024U * 1024U);

            THEN("it never returns less than kIpcMaxFrameBytes, preserving today's behaviour")
            {
                REQUIRE(frame_bytes >= merovingian::ipc::kIpcMaxFrameBytes);
            }
        }
    }

    GIVEN("a large custom response cap, e.g. join_response_max_size=64MiB for a huge room's send_join")
    {
        WHEN("the frame budget is computed")
        {
            auto const frame_bytes = merovingian::ipc::frame_bytes_for_response_cap(64U * 1024U * 1024U);

            THEN("it comfortably exceeds the base64-encoded 4/3 expansion of the response cap")
            {
                REQUIRE(frame_bytes > (64U * 1024U * 1024U * 4U) / 3U);
            }
        }
    }

    GIVEN("a response cap of zero")
    {
        WHEN("the frame budget is computed")
        {
            auto const frame_bytes = merovingian::ipc::frame_bytes_for_response_cap(0U);

            THEN("it falls back to kIpcMaxFrameBytes rather than an unusably small frame")
            {
                REQUIRE(frame_bytes == merovingian::ipc::kIpcMaxFrameBytes);
            }
        }
    }
}

SCENARIO("IpcChannel performs encrypted key exchange on construction", "[ipc][channel][security]")
{
    GIVEN("a socketpair with server and client fds")
    {
        WHEN("both sides construct IpcChannel concurrently")
        {
            auto pair = make_channel_pair();

            THEN("both channels are constructed without exception")
            {
                CHECK(pair.server != nullptr);
                CHECK(pair.client != nullptr);
            }

            AND_THEN("both channels report healthy")
            {
                CHECK(pair.server->healthy());
                CHECK(pair.client->healthy());
            }

            pair.server->stop();
            pair.client->stop();
        }
    }
}

SCENARIO("IpcChannel rejects a peer that lacks the shared IPC auth key", "[ipc][channel][security]")
{
    GIVEN("a socketpair where the server and client derive different IpcAuthKeys")
    {
        WHEN("both sides attempt the authenticated handshake")
        {
            auto const [server_ex, client_ex] = make_mismatched_channel_pair();

            THEN("at least one side throws a runtime_error (fail-closed)")
            {
                // The MAC exchange is symmetric: the side that receives the
                // wrong peer MAC throws. Exactly which side throws depends on
                // scheduling, but the handshake must not silently succeed.
                REQUIRE((server_ex != nullptr || client_ex != nullptr));
            }
        }
    }
}

SCENARIO("IpcChannel delivers a request and matching response", "[ipc][channel][request_response]")
{
    GIVEN("a connected server and client channel pair")
    {
        auto pair = make_channel_pair();

        auto received = std::string{};
        auto received_id = std::uint64_t{0U};

        // Server echoes every request back as a response.
        pair.server->set_request_handler([&pair, &received, &received_id](std::uint64_t id, std::string json) {
            received_id = id;
            received = json;
            pair.server->send_response(id, R"({"type":"echo_reply","ok":true})");
        });
        pair.server->start();
        pair.client->start();

        WHEN("the client sends a request")
        {
            auto const body = R"({"type":"ping","data":"hello"})";
            auto const timeout = std::chrono::seconds{5};
            auto const reply = pair.client->send_request(body, timeout);

            THEN("the client receives a reply")
            {
                REQUIRE(reply.has_value());
                CHECK(reply->find("echo_reply") != std::string::npos);
            }

            AND_THEN("the server received the request body")
            {
                CHECK(received.find("ping") != std::string::npos);
                CHECK(received.find("hello") != std::string::npos);
            }

            AND_THEN("the reply_to id is present in the reply frame")
            {
                auto const id_str = std::to_string(received_id);
                CHECK(reply->find(id_str) != std::string::npos);
            }
        }

        pair.server->stop();
        pair.client->stop();
    }
}

SCENARIO("IpcChannel delivers a notification without expecting a reply", "[ipc][channel][notification]")
{
    GIVEN("a connected server and client channel pair")
    {
        auto pair = make_channel_pair();
        auto notified = std::atomic<bool>{false};

        pair.server->set_request_handler([&notified](std::uint64_t /*id*/, std::string /*json*/) {
            notified.store(true);
        });
        pair.server->start();
        pair.client->start();

        WHEN("the client sends a notification")
        {
            std::ignore = pair.client->send_notification(R"({"type":"event"})");

            auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds{2};
            while (!notified.load() && std::chrono::steady_clock::now() < deadline)
            {
                std::this_thread::sleep_for(std::chrono::milliseconds{10});
            }

            THEN("the server receives the notification")
            {
                CHECK(notified.load());
            }
        }

        pair.server->stop();
        pair.client->stop();
    }
}

SCENARIO("IpcChannel send_request returns nullopt on timeout when no reply is sent", "[ipc][channel][timeout]")
{
    GIVEN("a server that receives but never replies")
    {
        auto pair = make_channel_pair();

        pair.server->set_request_handler([](std::uint64_t /*id*/, std::string /*json*/) {
        });
        pair.server->start();
        pair.client->start();

        WHEN("the client sends a request with a short timeout")
        {
            auto const reply = pair.client->send_request(R"({"type":"wait"})", std::chrono::seconds{1});

            THEN("the reply is nullopt")
            {
                CHECK(!reply.has_value());
            }
        }

        pair.server->stop();
        pair.client->stop();
    }
}

SCENARIO("IpcChannel stop is idempotent and healthy reflects the stopped state", "[ipc][channel][lifecycle]")
{
    GIVEN("a connected channel pair")
    {
        auto pair = make_channel_pair();

        THEN("both channels report healthy before start")
        {
            CHECK(pair.server->healthy());
            CHECK(pair.client->healthy());
        }

        WHEN("the client is stopped twice")
        {
            pair.client->stop();
            pair.client->stop();

            THEN("the channel reports not healthy")
            {
                CHECK_FALSE(pair.client->healthy());
            }
        }

        pair.server->stop();
        pair.client->stop();
    }
}

SCENARIO("IpcChannel send_request returns nullopt on a stopped channel", "[ipc][channel][lifecycle]")
{
    GIVEN("a connected channel pair")
    {
        auto pair = make_channel_pair();
        pair.server->start();
        pair.client->start();

        WHEN("the client is stopped before sending a request")
        {
            pair.client->stop();
            auto const reply = pair.client->send_request(R"({"type":"ping"})", std::chrono::seconds{1});

            THEN("the request returns nullopt immediately")
            {
                CHECK_FALSE(reply.has_value());
            }
        }

        pair.server->stop();
    }
}

// stop() must wake the dispatcher however its thread is scheduled. The dispatcher tests
// `running_` under dispatch_mu_ before it waits; a stop() that changed `running_` and
// notified without that mutex could land between the test and the wait, lose the wakeup,
// and leave stop() joining a thread that never wakes (a FreeBSD CI run hung here for 18
// minutes). The race window is a few instructions wide, so this cannot fail on demand: it
// repeats start and stop, and a reintroduced lost wakeup shows up as this test hanging.
SCENARIO("IpcChannel stop always returns, however its dispatcher is scheduled", "[ipc][channel][lifecycle][stop-race]")
{
    GIVEN("many freshly started channel pairs")
    {
        constexpr auto rounds = 300;

        WHEN("each is stopped straight after it starts")
        {
            auto stopped = 0;
            for (auto round = 0; round < rounds; ++round)
            {
                auto pair = make_channel_pair();
                pair.server->start();
                pair.client->start();
                pair.client->stop();
                pair.server->stop();
                ++stopped;
            }

            THEN("every stop returned")
            {
                CHECK(stopped == rounds);
            }
        }
    }
}

SCENARIO("IpcChannel handles multiple concurrent requests with matching replies", "[ipc][channel][concurrent]")
{
    GIVEN("a server that echoes each request id back")
    {
        auto pair = make_channel_pair();

        pair.server->set_request_handler([server = pair.server.get()](std::uint64_t id, std::string json) {
            auto const id_str = std::to_string(id);
            // The channel injects "id"/"reply_to" into every frame, so the body
            // must NOT reuse those keys (canonicaljson rejects duplicate keys,
            // which would make the client's reader_loop drop the reply). Echo
            // the request id under a non-conflicting key instead.
            server->send_response(id,
                                  std::string{R"({"type":"echo","echoed_id":)"} + id_str + R"(,"json":)" + json + "}");
        });
        pair.server->start();
        pair.client->start();

        WHEN("two requests are sent concurrently")
        {
            auto reply_a = std::optional<std::string>{};
            auto reply_b = std::optional<std::string>{};
            auto t1 = std::thread{[client = pair.client.get(), &reply_a]() {
                reply_a = client->send_request(R"({"type":"a"})", std::chrono::seconds{5});
            }};
            auto t2 = std::thread{[client = pair.client.get(), &reply_b]() {
                reply_b = client->send_request(R"({"type":"b"})", std::chrono::seconds{5});
            }};
            t1.join();
            t2.join();

            THEN("both replies arrive and contain distinct request ids")
            {
                REQUIRE(reply_a.has_value());
                REQUIRE(reply_b.has_value());
                CHECK(reply_a->find("\"type\":\"echo\"") != std::string::npos);
                CHECK(reply_b->find("\"type\":\"echo\"") != std::string::npos);
                CHECK(reply_a->find("\"type\":\"a\"") != std::string::npos);
                CHECK(reply_b->find("\"type\":\"b\"") != std::string::npos);
            }
        }

        pair.server->stop();
        pair.client->stop();
    }
}

SCENARIO("IpcChannel routes responses while a request handler is blocked on a caller-held lock",
         "[ipc][channel][dispatch]")
{
    GIVEN("a server whose request handler needs a mutex held by a thread that is waiting on send_request")
    {
        // Models the federation-worker drip-feed deadlock: a worker relay
        // thread holds runtime.mutex across a pdu_ingest send_request to
        // main, and main sends a room_sync notification — whose handler
        // needs that same mutex — immediately before the pdu_ingest
        // response. If the channel invokes request handlers inline on its
        // reader thread, the reader blocks on the mutex and never routes
        // the response sitting right behind the notification; the
        // send_request can only time out.
        auto pair = make_channel_pair();

        auto shared_mutex = std::mutex{};
        auto poke_handled = std::atomic<bool>{false};

        // Server side ("worker"): handling a poke requires shared_mutex.
        pair.server->set_request_handler([&shared_mutex, &poke_handled](std::uint64_t /*id*/, std::string /*json*/) {
            auto const guard = std::lock_guard{shared_mutex};
            poke_handled.store(true);
        });
        // Client side ("main"): answering a query first pokes the server,
        // then replies — the poke frame precedes the response frame on the
        // wire, exactly as notify_room_changed precedes send_response.
        pair.client->set_request_handler([client = pair.client.get()](std::uint64_t id, std::string /*json*/) {
            std::ignore = client->send_notification(R"({"type":"poke"})");
            client->send_response(id, R"({"type":"query_result"})");
        });
        pair.server->start();
        pair.client->start();

        WHEN("the server sends a request while holding the mutex its own request handler needs")
        {
            auto reply = std::optional<std::string>{};
            {
                auto const guard = std::lock_guard{shared_mutex};
                reply = pair.server->send_request(R"({"type":"query"})", std::chrono::seconds{5});
            }

            THEN("the response is delivered instead of timing out, and the poke completes once the lock is free")
            {
                REQUIRE(reply.has_value());
                CHECK(reply->find("query_result") != std::string::npos);

                // The mutex is released now, so the queued poke handler must
                // be able to run to completion before the channels stop.
                auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds{2};
                while (!poke_handled.load() && std::chrono::steady_clock::now() < deadline)
                {
                    std::this_thread::sleep_for(std::chrono::milliseconds{5});
                }
                CHECK(poke_handled.load());
            }
        }

        pair.server->stop();
        pair.client->stop();
    }
}

SCENARIO("IpcChannel dispatches request frames in arrival order", "[ipc][channel][dispatch]")
{
    GIVEN("a server that records the type of every notification it handles")
    {
        auto pair = make_channel_pair();

        auto seen_mutex = std::mutex{};
        auto seen = std::vector<std::string>{};

        pair.server->set_request_handler([&seen_mutex, &seen](std::uint64_t /*id*/, std::string json) {
            auto const guard = std::lock_guard{seen_mutex};
            seen.push_back(json_get_str(json, "type"));
        });
        pair.server->start();
        pair.client->start();

        WHEN("the client sends several notifications from one thread")
        {
            auto const sent = std::vector<std::string>{"n0", "n1", "n2", "n3", "n4", "n5", "n6", "n7"};
            for (auto const& type : sent)
            {
                std::ignore = pair.client->send_notification(std::string{R"({"type":")"} + type + R"("})");
            }

            THEN("the server handles every notification in the order it was sent")
            {
                auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
                while (std::chrono::steady_clock::now() < deadline)
                {
                    {
                        auto const guard = std::lock_guard{seen_mutex};
                        if (seen.size() == sent.size())
                        {
                            break;
                        }
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds{5});
                }
                auto const guard = std::lock_guard{seen_mutex};
                REQUIRE(seen == sent);
            }
        }

        pair.server->stop();
        pair.client->stop();
    }
}

SCENARIO("IpcChannel request handlers can offload slow work to a thread pool without stalling later requests",
         "[ipc][channel][dispatch][thread_pool]")
{
    GIVEN("a connected channel pair whose server delegates every request to a thread pool")
    {
        auto pair = make_channel_pair();

        // Two workers are enough: one runs the slow request while the other
        // handles the fast request concurrently.
        auto handler_pool = merovingian::net::ThreadPool{2U};

        auto results_mutex = std::mutex{};
        auto results = std::vector<std::pair<std::string, std::chrono::steady_clock::time_point>>{};

        pair.server->set_request_handler([server = pair.server.get(), &handler_pool, &results_mutex,
                                          &results](std::uint64_t id, std::string json) {
            auto const type = json_get_str(json, "type");
            // Offload the real work so the dispatch thread returns immediately
            // and can route the next frame. This mirrors WorkerPool behaviour.
            std::ignore = handler_pool.submit([server, id, type, json = std::move(json), &results_mutex, &results]() {
                if (type == "slow")
                {
                    std::this_thread::sleep_for(std::chrono::milliseconds{400});
                }

                server->send_response(id, std::string{"{\"type\":\"reply\",\"req_type\":\""} + type + "\"}");

                {
                    auto const guard = std::lock_guard{results_mutex};
                    results.emplace_back(type, std::chrono::steady_clock::now());
                }
            });
        });
        pair.server->start();
        pair.client->start();

        WHEN("a slow request and a fast request are sent concurrently")
        {
            auto slow_reply = std::optional<std::string>{};
            auto fast_reply = std::optional<std::string>{};
            auto reply_times_mutex = std::mutex{};
            auto slow_reply_time = std::chrono::steady_clock::time_point{};
            auto fast_reply_time = std::chrono::steady_clock::time_point{};

            auto slow_thread = std::thread{[&pair, &slow_reply, &reply_times_mutex, &slow_reply_time]() {
                slow_reply = pair.client->send_request(R"({"type":"slow"})", std::chrono::seconds{5});
                auto const guard = std::lock_guard{reply_times_mutex};
                slow_reply_time = std::chrono::steady_clock::now();
            }};
            auto fast_thread = std::thread{[&pair, &fast_reply, &reply_times_mutex, &fast_reply_time]() {
                fast_reply = pair.client->send_request(R"({"type":"fast"})", std::chrono::seconds{5});
                auto const guard = std::lock_guard{reply_times_mutex};
                fast_reply_time = std::chrono::steady_clock::now();
            }};

            slow_thread.join();
            fast_thread.join();

            THEN("both requests receive replies")
            {
                REQUIRE(slow_reply.has_value());
                REQUIRE(fast_reply.has_value());
            }

            AND_THEN("the fast request is replied to before the slow request finishes")
            {
                {
                    auto const guard = std::lock_guard{reply_times_mutex};
                    REQUIRE(fast_reply_time < slow_reply_time);
                }

                auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
                while (std::chrono::steady_clock::now() < deadline)
                {
                    {
                        auto const guard = std::lock_guard{results_mutex};
                        if (results.size() == 2U)
                        {
                            break;
                        }
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds{5});
                }

                auto const guard = std::lock_guard{results_mutex};
                REQUIRE(results.size() == 2U);
                REQUIRE(results[0].first == "fast");
                REQUIRE(results[1].first == "slow");
            }
        }

        // Stop the pool before the channels so no in-flight worker tries to
        // send_response after the channel has been destroyed.
        handler_pool.request_stop();
        pair.server->stop();
        pair.client->stop();
    }
}

SCENARIO("IpcChannel enforces a per-channel in-flight cap and replies with an explicit overload error",
         "[ipc][channel][backpressure]")
{
    GIVEN("a connected channel pair whose server has max_in_flight=2 and offloads to a thread pool")
    {
        auto pair = make_channel_pair();
        pair.server->set_max_in_flight(2U);

        // Two workers are enough to run the two allowed requests concurrently.
        auto handler_pool = merovingian::net::ThreadPool{2U};

        pair.server->set_request_handler(
            [server = pair.server.get(), &handler_pool](std::uint64_t id, std::string /*json*/) {
                if (!server->try_acquire_in_flight())
                {
                    server->send_response(id, R"({"status":"main_overloaded","reason":"per-channel cap reached"})");
                    return;
                }
                std::ignore = handler_pool.submit([server, id]() {
                    std::this_thread::sleep_for(std::chrono::milliseconds{50});
                    server->send_response(id, R"({"status":"ok"})");
                    server->release_in_flight();
                });
            });
        pair.server->start();
        pair.client->start();

        WHEN("three concurrent requests are sent")
        {
            auto futures = std::vector<std::future<std::optional<std::string>>>{};
            for ([[maybe_unused]] auto i = 0; i < 3; ++i)
            {
                futures.push_back(std::async(std::launch::async, [&pair]() {
                    return pair.client->send_request(R"({"type":"probe"})", std::chrono::seconds{5});
                }));
            }
            auto results = std::vector<std::optional<std::string>>{};
            results.reserve(futures.size());
            for (auto& future : futures)
            {
                results.push_back(future.get());
            }

            THEN("every caller receives a reply")
            {
                REQUIRE(results.size() == 3U);
                for (auto const& result : results)
                {
                    REQUIRE(result.has_value());
                }
            }
            AND_THEN("exactly two requests are processed and one gets the explicit overload reply")
            {
                auto ok_count = 0U;
                auto overload_count = 0U;
                for (auto const& result : results)
                {
                    if (result->find("\"status\":\"ok\"") != std::string::npos)
                    {
                        ++ok_count;
                    }
                    else if (result->find("main_overloaded") != std::string::npos)
                    {
                        ++overload_count;
                    }
                }
                REQUIRE(ok_count == 2U);
                REQUIRE(overload_count == 1U);
            }
        }

        // Stop the pool before the channels so no in-flight worker tries to
        // send_response after the channel has been destroyed.
        handler_pool.request_stop();
        pair.server->stop();
        pair.client->stop();
    }
}

SCENARIO("IpcChannel dispatch thread survives an unhandled request-handler exception",
         "[ipc][channel][dispatch][error-paths]")
{
    GIVEN("a connected channel pair with a request handler that always throws")
    {
        REQUIRE(sodium_init() >= 0);

        auto pair = make_channel_pair();

        auto handler_ran = std::atomic<bool>{false};
        pair.server->set_request_handler([&handler_ran](std::uint64_t /*id*/, std::string /*json*/) {
            handler_ran.store(true);
            throw std::runtime_error{"boom"};
        });
        pair.server->start();
        pair.client->start();

        WHEN("the client sends a request and the server handler throws")
        {
            auto const reply = pair.client->send_request(R"({"type":"test"})", std::chrono::seconds{10});

            THEN("the client sees no reply because the channel became unhealthy")
            {
                REQUIRE_FALSE(reply.has_value());
            }
            AND_THEN("the throwing handler actually ran")
            {
                REQUIRE(handler_ran.load());
            }
            AND_THEN("the server channel reports unhealthy")
            {
                REQUIRE_FALSE(pair.server->healthy());
            }
        }

        pair.server->stop();
        pair.client->stop();
    }
}
SCENARIO("IpcChannel marks the channel unhealthy when the dispatch queue count cap is exceeded",
         "[ipc][channel][dispatch][backpressure]")
{
    GIVEN("a connected pair with a small dispatch queue count cap and a slow handler")
    {
        auto pair = make_channel_pair();
        pair.server->set_dispatch_queue_limits(2U, 0U);

        auto block = std::atomic<bool>{true};
        auto handled = std::atomic<std::size_t>{0U};
        pair.server->set_request_handler([&block, &handled](std::uint64_t /*id*/, std::string /*json*/) {
            ++handled;
            while (block.load())
            {
                std::this_thread::sleep_for(std::chrono::milliseconds{10});
            }
        });
        pair.server->start();
        pair.client->start();

        WHEN("the client sends more request frames than the queue cap")
        {
            for (auto i = 0; i < 5; ++i)
            {
                auto body = std::string{R"({"type":"flood","i":)"} + std::to_string(i) + "}";
                std::ignore = pair.client->send_notification(body);
            }

            auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds{2};
            while (pair.server->healthy() && std::chrono::steady_clock::now() < deadline)
            {
                std::this_thread::sleep_for(std::chrono::milliseconds{5});
            }

            THEN("the server channel becomes unhealthy rather than pinning unbounded frames")
            {
                REQUIRE_FALSE(pair.server->healthy());
            }
            AND_THEN("no more than the count cap plus one handler slot is accepted")
            {
                block.store(false);
                auto const drain_deadline = std::chrono::steady_clock::now() + std::chrono::seconds{2};
                while (handled.load() < 3U && std::chrono::steady_clock::now() < drain_deadline)
                {
                    std::this_thread::sleep_for(std::chrono::milliseconds{5});
                }
                REQUIRE(handled.load() <= 3U);
            }
        }

        block.store(false);
        pair.server->stop();
        pair.client->stop();
    }
}

SCENARIO("IpcChannel marks the channel unhealthy when the dispatch queue byte cap is exceeded",
         "[ipc][channel][dispatch][backpressure]")
{
    GIVEN("a connected pair with a small dispatch queue byte cap and a slow handler")
    {
        auto pair = make_channel_pair();
        // Count unbounded; bound only the queued bytes to a value smaller than a
        // single notification frame body (before framing overhead).
        pair.server->set_dispatch_queue_limits(0U, 16U);

        auto block = std::atomic<bool>{true};
        pair.server->set_request_handler([&block](std::uint64_t /*id*/, std::string /*json*/) {
            while (block.load())
            {
                std::this_thread::sleep_for(std::chrono::milliseconds{10});
            }
        });
        pair.server->start();
        pair.client->start();

        WHEN("the client sends a frame larger than the byte cap")
        {
            std::ignore = pair.client->send_notification(R"({"type":"flood","pad":"0123456789abcdef"})");

            auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds{2};
            while (pair.server->healthy() && std::chrono::steady_clock::now() < deadline)
            {
                std::this_thread::sleep_for(std::chrono::milliseconds{5});
            }

            THEN("the server channel becomes unhealthy rather than pinning the oversize frame")
            {
                REQUIRE_FALSE(pair.server->healthy());
            }
        }

        block.store(false);
        pair.server->stop();
        pair.client->stop();
    }
}

// Regression for #451: a body of exactly "{}" (no fields) was appended after
// the frame header comma, producing {"id":1,} — invalid JSON. The peer's
// parser rejected the frame and marked the channel unhealthy, tearing down
// the worker link.
SCENARIO("IpcChannel build_frame emits valid JSON for an empty-object body", "[ipc][channel][framing]")
{
    GIVEN("a healthy channel pair")
    {
        auto pair = make_channel_pair();

        WHEN("frames are built from empty and non-empty bodies")
        {
            auto const empty_body = pair.server->build_frame(1U, std::nullopt, "{}");
            auto const empty_reply = pair.server->build_frame(2U, std::uint64_t{1U}, "{}");
            auto const with_field = pair.server->build_frame(3U, std::nullopt, R"({"type":"ping"})");

            THEN("no frame carries a trailing comma")
            {
                REQUIRE(empty_body == R"({"id":1})");
                REQUIRE(empty_reply == R"({"id":2,"reply_to":1})");
                REQUIRE(with_field == R"({"id":3,"type":"ping"})");
            }
        }

        pair.server->stop();
        pair.client->stop();
    }
}

namespace
{
struct Fed12StopChannels final
{
    ChannelPair& pair;
    ~Fed12StopChannels() noexcept
    {
        pair.server->stop();
        pair.client->stop();
    }
};
} // namespace

SCENARIO("EDU authorization uses owned metadata on the exact pending channel", "[ipc][fed-12-live-context]")
{
    GIVEN("two authenticated channels whose first requests have colliding numeric IDs")
    {
        auto trusted = make_channel_pair();
        auto generic = make_channel_pair();
        auto trusted_id_promise = std::promise<std::uint64_t>{};
        auto generic_id_promise = std::promise<std::uint64_t>{};
        auto trusted_id = trusted_id_promise.get_future();
        auto generic_id = generic_id_promise.get_future();
        auto const stop_trusted = Fed12StopChannels{trusted};
        auto const stop_generic = Fed12StopChannels{generic};
        trusted.client->set_request_handler([&](std::uint64_t id, std::string) {
            trusted_id_promise.set_value(id);
        });
        generic.client->set_request_handler([&](std::uint64_t id, std::string) {
            generic_id_promise.set_value(id);
        });
        trusted.server->start();
        trusted.client->start();
        generic.server->start();
        generic.client->start();
        auto verified_origin = std::string{"a.remote.example"};

        WHEN("one request carries main-owned identity and the other only claims it in JSON")
        {
            auto trusted_reply = std::async(std::launch::async, [&] {
                return trusted.server->send_request(R"({"type":"fed_request"})", std::chrono::seconds{10},
                                                    verified_origin);
            });
            auto generic_reply = std::async(std::launch::async, [&] {
                return generic.server->send_request(R"({"type":"fed_request","origin":"a.remote.example"})",
                                                    std::chrono::seconds{10});
            });
            THEN("only an exact live identity on the original channel authorizes the relay")
            {
                REQUIRE(trusted_id.wait_for(std::chrono::seconds{3}) == std::future_status::ready);
                REQUIRE(generic_id.wait_for(std::chrono::seconds{3}) == std::future_status::ready);
                auto const parent = trusted_id.get();
                auto const other_parent = generic_id.get();
                REQUIRE(parent == other_parent);
                // Arrival proves the pending entry already owns its identity.
                verified_origin.clear();
                verified_origin.shrink_to_fit();
                CHECK(trusted.server->matches_pending_origin(parent, "a.remote.example"));
                CHECK_FALSE(trusted.server->matches_pending_origin(parent, "b.remote.example"));
                CHECK_FALSE(trusted.server->matches_pending_origin(parent, "A.remote.example"));
                CHECK_FALSE(trusted.server->matches_pending_origin(parent, ""));
                CHECK_FALSE(trusted.server->matches_pending_origin(0U, "a.remote.example"));
                CHECK_FALSE(generic.server->matches_pending_origin(parent, "a.remote.example"));
                CHECK_FALSE(trusted.client->matches_pending_origin(parent, "a.remote.example"));
                trusted.client->send_response(parent, R"({"type":"fed_response"})");
                generic.client->send_response(other_parent, R"({"type":"fed_response"})");
                REQUIRE(trusted_reply.wait_for(std::chrono::seconds{3}) == std::future_status::ready);
                REQUIRE(generic_reply.wait_for(std::chrono::seconds{3}) == std::future_status::ready);
                CHECK(trusted_reply.get().has_value());
                CHECK(generic_reply.get().has_value());
                CHECK_FALSE(trusted.server->matches_pending_origin(parent, "a.remote.example"));
                CHECK_FALSE(generic.server->matches_pending_origin(other_parent, "a.remote.example"));
            }
        }
    }
}

SCENARIO("expired or stopped pending requests cannot authorize EDU relays", "[ipc][fed-12-live-context]")
{
    GIVEN("an authenticated pending request with a short monotonic deadline")
    {
        auto pair = make_channel_pair();
        auto observed_promise = std::promise<std::uint64_t>{};
        auto observed = observed_promise.get_future();
        auto const stop = Fed12StopChannels{pair};
        pair.client->set_request_handler([&](std::uint64_t id, std::string) {
            observed_promise.set_value(id);
        });
        pair.server->start();
        pair.client->start();

        WHEN("the deadline expires without a worker response")
        {
            auto reply = std::async(std::launch::async, [&] {
                return pair.server->send_request(R"({"type":"fed_request"})", std::chrono::seconds{1},
                                                 "a.remote.example");
            });
            THEN("the wait ends without a response and its parent no longer authorizes")
            {
                REQUIRE(observed.wait_for(std::chrono::seconds{3}) == std::future_status::ready);
                auto const parent = observed.get();
                REQUIRE(reply.wait_for(std::chrono::seconds{3}) == std::future_status::ready);
                CHECK_FALSE(reply.get().has_value());
                CHECK_FALSE(pair.server->matches_pending_origin(parent, "a.remote.example"));
            }
        }
        WHEN("the channel stops while the parent is still pending")
        {
            auto reply = std::async(std::launch::async, [&] {
                return pair.server->send_request(R"({"type":"fed_request"})", std::chrono::seconds{10},
                                                 "a.remote.example");
            });
            THEN("stop wakes the waiter and prevents any further admission")
            {
                REQUIRE(observed.wait_for(std::chrono::seconds{3}) == std::future_status::ready);
                auto const parent = observed.get();
                REQUIRE(pair.server->matches_pending_origin(parent, "a.remote.example"));
                pair.server->stop();
                REQUIRE(reply.wait_for(std::chrono::seconds{3}) == std::future_status::ready);
                CHECK_FALSE(reply.get().has_value());
                CHECK_FALSE(pair.server->matches_pending_origin(parent, "a.remote.example"));
            }
        }
    }
}

// F-74 (security audit run 2, ADR-0395): an EDU a worker relays is admitted only against a digest of an EDU that
// the main-verified request body carried, once per occurrence. Spec: server-server-api.md "Transactions" (the
// EDUs of a transaction are the sending server's, authenticated by the X-Matrix signature over the request).
SCENARIO("a pending request admits each EDU of its verified body once", "[ipc][f74-edu-binding]")
{
    GIVEN("a pending request whose verified body carried two EDUs, one of them twice")
    {
        auto pair = make_channel_pair();
        auto observed_promise = std::promise<std::uint64_t>{};
        auto observed = observed_promise.get_future();
        auto const stop = Fed12StopChannels{pair};
        pair.client->set_request_handler([&](std::uint64_t id, std::string) {
            observed_promise.set_value(id);
        });
        pair.server->start();
        pair.client->start();
        auto reply = std::async(std::launch::async, [&] {
            return pair.server->send_request(
                R"({"type":"fed_request"})", std::chrono::seconds{10}, "a.remote.example",
                std::vector<std::string>{"digest-typing", "digest-receipt", "digest-typing"});
        });
        REQUIRE(observed.wait_for(std::chrono::seconds{3}) == std::future_status::ready);
        auto const parent = observed.get();

        // A repeated EDU is one admission per occurrence, so a replay runs out of digests.
        WHEN("the EDUs are admitted one by one")
        {
            auto const first = pair.server->consume_pending_edu(parent, "a.remote.example", "digest-typing");
            auto const first_again = pair.server->consume_pending_edu(parent, "a.remote.example", "digest-typing");
            auto const first_third = pair.server->consume_pending_edu(parent, "a.remote.example", "digest-typing");
            auto const second = pair.server->consume_pending_edu(parent, "a.remote.example", "digest-receipt");
            auto const second_again = pair.server->consume_pending_edu(parent, "a.remote.example", "digest-receipt");

            THEN("each occurrence is admitted once and no more")
            {
                CHECK(first);
                CHECK(first_again);
                CHECK_FALSE(first_third);
                CHECK(second);
                CHECK_FALSE(second_again);
            }
        }
        // A wrong guess must consume nothing, or a worker could burn a genuine EDU's place.
        WHEN("an EDU whose digest the body did not carry is offered")
        {
            auto const absent = pair.server->consume_pending_edu(parent, "a.remote.example", "digest-forged");
            auto const empty = pair.server->consume_pending_edu(parent, "a.remote.example", "");
            auto const genuine = pair.server->consume_pending_edu(parent, "a.remote.example", "digest-receipt");

            THEN("it is refused, and a refusal does not use up a genuine EDU")
            {
                CHECK_FALSE(absent);
                CHECK_FALSE(empty);
                CHECK(genuine);
            }
        }
        // A digest is necessary, not sufficient: the origin, parent and channel checks stay in force.
        WHEN("a genuine EDU is offered under another origin, another parent, or the worker's own end of the channel")
        {
            auto const other_origin = pair.server->consume_pending_edu(parent, "b.remote.example", "digest-receipt");
            auto const empty_origin = pair.server->consume_pending_edu(parent, "", "digest-receipt");
            auto const other_parent =
                pair.server->consume_pending_edu(parent + 1U, "a.remote.example", "digest-receipt");
            auto const wrong_channel = pair.client->consume_pending_edu(parent, "a.remote.example", "digest-receipt");
            auto const rightful = pair.server->consume_pending_edu(parent, "a.remote.example", "digest-receipt");

            THEN("the origin check still applies, and only the owning channel and parent admit it")
            {
                CHECK_FALSE(other_origin);
                CHECK_FALSE(empty_origin);
                CHECK_FALSE(other_parent);
                CHECK_FALSE(wrong_channel);
                CHECK(rightful);
            }
        }

        pair.client->send_response(parent, R"({"type":"fed_response"})");
        REQUIRE(reply.wait_for(std::chrono::seconds{3}) == std::future_status::ready);
        std::ignore = reply.get();

        WHEN("the request has completed")
        {
            THEN("its digests admit nothing")
            {
                CHECK_FALSE(pair.server->consume_pending_edu(parent, "a.remote.example", "digest-receipt"));
            }
        }
    }

    // Every other request binds no digests, so a matching origin alone is no longer enough.
    GIVEN("a pending request sent with no digests, as for any request that is not a verified /send")
    {
        auto pair = make_channel_pair();
        auto observed_promise = std::promise<std::uint64_t>{};
        auto observed = observed_promise.get_future();
        auto const stop = Fed12StopChannels{pair};
        pair.client->set_request_handler([&](std::uint64_t id, std::string) {
            observed_promise.set_value(id);
        });
        pair.server->start();
        pair.client->start();
        auto reply = std::async(std::launch::async, [&] {
            return pair.server->send_request(R"({"type":"fed_request"})", std::chrono::seconds{10}, "a.remote.example");
        });
        REQUIRE(observed.wait_for(std::chrono::seconds{3}) == std::future_status::ready);
        auto const parent = observed.get();

        WHEN("any EDU is offered under its live, correct origin")
        {
            auto const admitted = pair.server->consume_pending_edu(parent, "a.remote.example", "digest-typing");
            auto const origin_only = pair.server->matches_pending_origin(parent, "a.remote.example");

            THEN("none is admitted, though the origin alone still matches")
            {
                CHECK_FALSE(admitted);
                CHECK(origin_only);
            }
        }

        pair.client->send_response(parent, R"({"type":"fed_response"})");
        REQUIRE(reply.wait_for(std::chrono::seconds{3}) == std::future_status::ready);
        std::ignore = reply.get();
    }
}

// F-74 (ADR-0395): the digests main binds relayed EDUs to come from the body it authenticated, by the same
// parse and canonical serialisation the worker's /send handler applies, so an honest relay always matches.
SCENARIO("a verified /send body yields one digest per EDU it carries", "[ipc][f74-edu-binding][f74-digests]")
{
    GIVEN("a signature-verified PUT /send whose body has two EDUs with their keys out of canonical order")
    {
        auto request = merovingian::homeserver::LocalHttpRequest{};
        request.method = "PUT";
        request.target = "/_matrix/federation/v1/send/txn1";
        request.sig_verified = true;
        request.verified_origin = "a.remote.example";
        request.body =
            R"({"pdus":[],"origin_server_ts":5,"origin":"a.remote.example","edus":[)"
            R"({"edu_type":"m.typing","content":{"typing":true,"user_id":"@u:a.remote.example","room_id":"!r:x"}},)"
            R"({"content":{"z":"café","a":1},"edu_type":"m.presence"}]})";
        constexpr auto limit = std::uint32_t{100U};

        WHEN("the digests are computed")
        {
            auto const digests = merovingian::homeserver::verified_send_edu_digests(request, limit);
            // The worker relays the canonical content: keys sorted, no insignificant whitespace, raw UTF-8.
            auto const typing = merovingian::federation::edu_relay_digest(
                "m.typing", R"({"room_id":"!r:x","typing":true,"user_id":"@u:a.remote.example"})");
            auto const presence =
                merovingian::federation::edu_relay_digest("m.presence", "{\"a\":1,\"z\":\"caf\xC3\xA9\"}");

            THEN("they are the digests of the canonical (edu_type, content) pairs, in body order")
            {
                REQUIRE(typing.has_value());
                REQUIRE(presence.has_value());
                REQUIRE(digests.size() == 2U);
                CHECK(digests[0] == *typing);
                CHECK(digests[1] == *presence);
            }
        }
        // One digest per occurrence, so a pending request admits the EDU that many times and no more.
        WHEN("the same EDU occurs twice in the body")
        {
            request.body =
                R"({"pdus":[],"origin_server_ts":5,"origin":"a.remote.example","edus":[)"
                R"({"edu_type":"m.typing","content":{"room_id":"!r:x"}},{"edu_type":"m.typing","content":{"room_id":"!r:x"}}]})";
            auto const digests = merovingian::homeserver::verified_send_edu_digests(request, limit);

            THEN("each occurrence has its own digest")
            {
                REQUIRE(digests.size() == 2U);
                CHECK(digests[0] == digests[1]);
            }
        }
        // The two fields are framed, so moving bytes between type and content cannot collide.
        WHEN("the type and content could be split differently to the same bytes")
        {
            auto const first = merovingian::federation::edu_relay_digest("m.a", "{}");
            auto const second = merovingian::federation::edu_relay_digest("m.a{", "}");
            auto const third = merovingian::federation::edu_relay_digest("m.a", "{} ");

            THEN("the digests differ")
            {
                REQUIRE(first.has_value());
                REQUIRE(second.has_value());
                REQUIRE(third.has_value());
                CHECK(*first != *second);
                CHECK(*first != *third);
            }
        }
        // Only a body main itself authenticated may bind anything.
        WHEN("the request was not signature-verified, is another endpoint, or has no verified origin")
        {
            auto unsigned_request = request;
            unsigned_request.sig_verified = false;
            auto other_endpoint = request;
            other_endpoint.target = "/_matrix/federation/v1/invite/!r:x/$e";
            auto get_request = request;
            get_request.method = "GET";
            auto no_origin = request;
            no_origin.verified_origin.clear();

            THEN("no digest is produced, so no EDU can be relayed under it")
            {
                CHECK(merovingian::homeserver::verified_send_edu_digests(unsigned_request, limit).empty());
                CHECK(merovingian::homeserver::verified_send_edu_digests(other_endpoint, limit).empty());
                CHECK(merovingian::homeserver::verified_send_edu_digests(get_request, limit).empty());
                CHECK(merovingian::homeserver::verified_send_edu_digests(no_origin, limit).empty());
            }
        }
        WHEN("an EDU holds a float or an out-of-range integer, or the body has a duplicate key or is not a transaction")
        {
            auto const with_content = [&](std::string const& content) {
                auto bad = request;
                bad.body = R"({"pdus":[],"origin_server_ts":5,"origin":"a.remote.example","edus":[)"
                           R"({"edu_type":"m.typing","content":)" +
                           content + "}]}";
                return merovingian::homeserver::verified_send_edu_digests(bad, limit);
            };
            auto not_a_transaction = request;
            not_a_transaction.body = R"({"edus":[{"edu_type":"m.typing","content":{}}]})";
            auto not_json = request;
            not_json.body = "not json";

            auto two_edus = request;
            two_edus.body = R"({"pdus":[],"origin_server_ts":5,"origin":"a.remote.example","edus":[)"
                            R"({"edu_type":"m.typing","content":{"a":1.5}},)"
                            R"({"edu_type":"m.typing","content":{"a":1}}]})";

            THEN("no digest exists for it, as the worker drops or refuses it, and an EDU beside it is still bound")
            {
                CHECK(merovingian::homeserver::verified_send_edu_digests(two_edus, limit).size() == 1U);
                CHECK(with_content(R"({"a":1.5})").empty());
                CHECK(with_content(R"({"a":9007199254740993})").empty());
                CHECK(with_content(R"({"a":1,"a":2})").empty());
                CHECK(merovingian::homeserver::verified_send_edu_digests(not_a_transaction, limit).empty());
                CHECK(merovingian::homeserver::verified_send_edu_digests(not_json, limit).empty());
            }
        }
        WHEN("the body carries more EDUs than the transaction limit")
        {
            auto const digests = merovingian::homeserver::verified_send_edu_digests(request, 1U);

            THEN("none is bound, because the worker refuses such a transaction whole")
            {
                CHECK(digests.empty());
            }
        }
    }
}

// F-08, F-09, F-35 (security audit run 2): a remote server must not be able to end an IPC
// channel. Only a frame that fails AEAD authentication, or that breaks the framing, is fatal.
// An authenticated frame whose application payload does not parse fails the one request it
// belonged to and leaves the channel up (ADR-0322). Every frame this process produces is valid
// UTF-8 by construction (ADR-0321).
namespace
{

// A channel pair plus a duplicate of the client's socket end, so a test can inject raw bytes
// into the stream the server reads, bypassing the client channel's own framing.
struct TappedChannelPair final
{
    ChannelPair channels{};
    merovingian::core::FileDescriptor tap{};
};

[[nodiscard]] auto make_tapped_channel_pair() -> TappedChannelPair
{
    auto [server_fd, client_fd] = make_socketpair();
    auto const tap_raw = ::fcntl(client_fd.get(), F_DUPFD_CLOEXEC, 0);
    REQUIRE(tap_raw >= 0);
    auto tapped = TappedChannelPair{};
    tapped.tap = merovingian::core::FileDescriptor{tap_raw};

    auto const auth_key = make_test_auth_key();
    auto server_ex = std::exception_ptr{};
    auto client_ex = std::exception_ptr{};
    auto t1 = std::thread{[&]() {
        try
        {
            tapped.channels.server = std::make_unique<merovingian::ipc::IpcChannel>(
                std::move(server_fd), merovingian::ipc::IpcChannel::Role::server, auth_key);
        }
        catch (...)
        {
            server_ex = std::current_exception();
        }
    }};
    auto t2 = std::thread{[&]() {
        try
        {
            tapped.channels.client = std::make_unique<merovingian::ipc::IpcChannel>(
                std::move(client_fd), merovingian::ipc::IpcChannel::Role::client, auth_key);
        }
        catch (...)
        {
            client_ex = std::current_exception();
        }
    }};
    t1.join();
    t2.join();
    REQUIRE(server_ex == nullptr);
    REQUIRE(client_ex == nullptr);
    return tapped;
}

// Writes `bytes` to a raw socket end.
auto write_all(int fd, std::string_view bytes) -> void
{
    auto written = std::size_t{0U};
    while (written < bytes.size())
    {
        auto const rc = ::write(fd, bytes.data() + written, bytes.size() - written);
        REQUIRE(rc > 0);
        written += static_cast<std::size_t>(rc);
    }
}

// An integer one above the canonical JSON limit of 2^53 - 1, which the parser refuses.
constexpr auto out_of_range_frame_body = std::string_view{R"({"type":"reply","depth":9007199254740992})"};

} // namespace

SCENARIO("A response with an out-of-range integer fails that one request and leaves the channel up",
         "[ipc][channel][f09][request_response][robustness]")
{
    GIVEN("a channel pair whose server answers the first request with an out-of-range integer")
    {
        auto pair = make_channel_pair();
        auto handled = std::atomic<std::size_t>{0U};
        pair.server->set_request_handler([&pair, &handled](std::uint64_t id, std::string /*json*/) {
            if (handled.fetch_add(1U) == 0U)
            {
                pair.server->send_response(id, out_of_range_frame_body);
            }
            else
            {
                pair.server->send_response(id, R"({"type":"reply","ok":true})");
            }
        });
        pair.server->start();
        pair.client->start();

        WHEN("the client sends the first request")
        {
            auto first = std::async(std::launch::async, [&] {
                return pair.client->send_request(R"({"type":"ping"})", std::chrono::seconds{120});
            });
            auto const released = first.wait_for(std::chrono::seconds{30}) == std::future_status::ready;

            THEN("the waiter is released without a response, long before its timeout")
            {
                REQUIRE(released);
                CHECK_FALSE(first.get().has_value());
            }
            AND_THEN("both ends of the channel are still healthy")
            {
                REQUIRE(released);
                CHECK(pair.client->healthy());
                CHECK(pair.server->healthy());
            }
            AND_THEN("the next request on the same channel is answered normally")
            {
                REQUIRE(released);
                auto const second = pair.client->send_request(R"({"type":"ping"})", std::chrono::seconds{10});
                REQUIRE(second.has_value());
                CHECK(second->find("\"ok\":true") != std::string::npos);
            }
        }

        pair.server->stop();
        pair.client->stop();
    }
}

SCENARIO("A request with an out-of-range integer is dropped and the channel keeps serving",
         "[ipc][channel][f09][dispatch][robustness]")
{
    GIVEN("a channel pair whose server records the requests its handler sees")
    {
        auto pair = make_channel_pair();
        auto seen = std::atomic<std::size_t>{0U};
        pair.server->set_request_handler([&pair, &seen](std::uint64_t id, std::string /*json*/) {
            ++seen;
            pair.server->send_response(id, R"({"type":"reply","ok":true})");
        });
        pair.server->start();
        pair.client->start();

        WHEN("the client sends a request carrying an out-of-range integer, then an ordinary one")
        {
            std::ignore = pair.client->send_notification(out_of_range_frame_body);
            auto const reply = pair.client->send_request(R"({"type":"ping"})", std::chrono::seconds{10});

            THEN("only the ordinary request reaches the handler and is answered")
            {
                REQUIRE(reply.has_value());
                CHECK(seen.load() == 1U);
            }
            AND_THEN("both ends of the channel are still healthy")
            {
                CHECK(pair.client->healthy());
                CHECK(pair.server->healthy());
            }
        }

        pair.server->stop();
        pair.client->stop();
    }
}

SCENARIO("An authenticated frame that is not valid UTF-8 does not end the channel", "[ipc][channel][f35][robustness]")
{
    GIVEN("a channel pair and a frame body with a raw 0xFF byte that bypasses ipc_json_str")
    {
        auto pair = make_channel_pair();
        auto seen = std::atomic<std::size_t>{0U};
        pair.server->set_request_handler([&pair, &seen](std::uint64_t id, std::string /*json*/) {
            ++seen;
            pair.server->send_response(id, R"({"type":"reply","ok":true})");
        });
        pair.server->start();
        pair.client->start();

        WHEN("the client sends it as a notification and then a normal request")
        {
            auto bad = std::string{R"({"type":"x","v":")"};
            bad += static_cast<char>(0xFF);
            bad += "\"}";
            std::ignore = pair.client->send_notification(bad);
            auto const reply = pair.client->send_request(R"({"type":"ping"})", std::chrono::seconds{10});

            THEN("the normal request is answered and the bad frame never reached the handler")
            {
                REQUIRE(reply.has_value());
                CHECK(seen.load() == 1U);
                CHECK(pair.server->healthy());
                CHECK(pair.client->healthy());
            }
        }

        pair.server->stop();
        pair.client->stop();
    }
}

SCENARIO("A frame that fails authentication still ends the channel", "[ipc][channel][f09][security]")
{
    GIVEN("a channel pair and a raw tap on the stream the server reads")
    {
        auto tapped = make_tapped_channel_pair();
        auto& pair = tapped.channels;
        pair.server->set_request_handler([](std::uint64_t /*id*/, std::string /*json*/) {
        });
        pair.server->start();
        pair.client->start();

        WHEN("bytes with a valid length prefix but no valid AEAD tag are written to the stream")
        {
            auto forged = std::string{};
            forged.push_back('\0');
            forged.push_back('\0');
            forged.push_back('\0');
            forged.push_back(static_cast<char>(64));
            forged.append(64U, 'A');
            write_all(tapped.tap.get(), forged);

            THEN("the server channel becomes unhealthy")
            {
                auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10};
                while (pair.server->healthy() && std::chrono::steady_clock::now() < deadline)
                {
                    std::this_thread::sleep_for(std::chrono::milliseconds{5});
                }
                REQUIRE_FALSE(pair.server->healthy());
            }
        }

        pair.server->stop();
        pair.client->stop();
    }
}

SCENARIO("A fed_request with non-UTF-8 bytes reaches the peer byte-exact over a live channel",
         "[ipc][channel][f35][framing]")
{
    GIVEN("a channel pair whose client deserialises every fed_request it is sent")
    {
        auto pair = make_channel_pair();
        auto received = std::promise<merovingian::homeserver::LocalHttpRequest>{};
        auto received_future = received.get_future();
        pair.client->set_request_handler([&pair, &received](std::uint64_t id, std::string json) {
            received.set_value(merovingian::ipc::read_worker_request(json).fed_request);
            pair.client->send_response(id, R"({"type":"fed_response","status":200,"headers":[],"body":""})");
        });
        pair.server->start();
        pair.client->start();

        WHEN("the server sends a request whose target, header value and body hold invalid UTF-8")
        {
            auto request = merovingian::homeserver::LocalHttpRequest{};
            request.method = "PUT";
            request.target = std::string{"/_matrix/federation/v1/send/t?x="} + static_cast<char>(0xFF);
            request.headers.push_back({"X-Pad", std::string{"a"} + static_cast<char>(0xFF) + "b"});
            request.body = std::string{"{\"k\":\""} + static_cast<char>(0xC0) + static_cast<char>(0x80) + "\"}";
            auto const reply =
                pair.server->send_request(merovingian::ipc::serialize_fed_request(request), std::chrono::seconds{10});

            THEN("the worker side answers, stays healthy, and read every field exactly")
            {
                REQUIRE(reply.has_value());
                REQUIRE(received_future.wait_for(std::chrono::seconds{10}) == std::future_status::ready);
                auto const got = received_future.get();
                CHECK(got.target == request.target);
                CHECK(got.body == request.body);
                REQUIRE(got.headers.size() == 1U);
                CHECK(got.headers.front().name == "X-Pad");
                CHECK(got.headers.front().value == request.headers.front().value);
                CHECK(pair.server->healthy());
                CHECK(pair.client->healthy());
            }
        }

        pair.server->stop();
        pair.client->stop();
    }
}

SCENARIO("A worker relay frame built with a non-UTF-8 field reaches main and keeps the channel up",
         "[ipc][channel][f08][framing]")
{
    GIVEN("a channel pair whose server answers every relay request")
    {
        auto pair = make_channel_pair();
        auto seen_alias = std::promise<std::string>{};
        auto seen_alias_future = seen_alias.get_future();
        pair.server->set_request_handler([&pair, &seen_alias](std::uint64_t id, std::string json) {
            seen_alias.set_value(merovingian::ipc::ipc_json_get_str(json, "room_alias"));
            pair.server->send_response(id, R"({"type":"directory_query_ingest_result","found":false})");
        });
        pair.server->start();
        pair.client->start();

        WHEN("the worker relays a directory query whose alias holds a raw 0xFF byte")
        {
            auto const alias = std::string{"#a"} + static_cast<char>(0xFF) + ":example.org";
            auto const body = std::string{R"({"type":"directory_query_ingest","room_alias":)"} +
                              merovingian::ipc::ipc_json_str(alias) + "}";
            auto const reply = pair.client->send_request(body, std::chrono::seconds{10});

            THEN("main's handler runs, answers, and neither end is marked unhealthy")
            {
                REQUIRE(reply.has_value());
                REQUIRE(seen_alias_future.wait_for(std::chrono::seconds{10}) == std::future_status::ready);
                CHECK(seen_alias_future.get().find("#a") == 0U);
                CHECK(pair.server->healthy());
                CHECK(pair.client->healthy());
            }
        }

        pair.server->stop();
        pair.client->stop();
    }
}

// F-23. A response over the frame cap used to be logged and dropped, and the requester waited for
// its whole timeout (130 s in main, 60 s in a worker) holding a thread. src/ipc/AGENTS.md rule 4:
// an oversize frame fails the send. The peer is told at once, in a frame that is itself small.
SCENARIO("A response over the frame cap releases the requester at once and the channel carries on",
         "[ipc][channel][f23][request_response]")
{
    GIVEN("a channel pair with a 64 KiB frame cap whose server answers the first request with 128 KiB")
    {
        auto pair = make_channel_pair(64U * 1024U);
        auto handled = std::atomic<std::size_t>{0U};
        pair.server->set_request_handler([&pair, &handled](std::uint64_t id, std::string /*json*/) {
            if (handled.fetch_add(1U) == 0U)
            {
                pair.server->send_response(id, R"({"type":"big","pad":")" + std::string(128U * 1024U, 'x') + R"("})");
            }
            else
            {
                pair.server->send_response(id, R"({"type":"reply","ok":true})");
            }
        });
        pair.server->start();
        pair.client->start();

        WHEN("the client sends the first request with a long timeout")
        {
            auto first = std::async(std::launch::async, [&] {
                return pair.client->send_request(R"({"type":"ping"})", std::chrono::seconds{120});
            });
            auto const released = first.wait_for(std::chrono::seconds{30}) == std::future_status::ready;

            THEN("the waiter is released without a response, long before its timeout")
            {
                REQUIRE(released);
                CHECK_FALSE(first.get().has_value());
            }
            AND_THEN("both ends of the channel are still healthy")
            {
                REQUIRE(released);
                CHECK(pair.client->healthy());
                CHECK(pair.server->healthy());
            }
            AND_THEN("the next request on the same channel is answered normally")
            {
                REQUIRE(released);
                auto const second = pair.client->send_request(R"({"type":"ping"})", std::chrono::seconds{10});
                REQUIRE(second.has_value());
                CHECK(second->find("\"ok\":true") != std::string::npos);
            }
        }

        pair.server->stop();
        pair.client->stop();
    }
}

// A body under the cap still builds a frame over it once the id/reply_to header is added; that edge was
// written, refused by write_frame and ignored, so the requester waited out its timeout.
SCENARIO("A body just under the frame cap whose frame is over it fails the send at once",
         "[ipc][channel][request_response][low-f6]")
{
    auto constexpr cap = 64U * 1024U;
    // Exactly 5 bytes under the cap: the "id":N header makes the built frame larger than the cap.
    auto const edge_body = [](std::size_t total) {
        auto const fixed = std::string{R"({"type":"edge","pad":""})"}.size();
        return R"({"type":"edge","pad":")" + std::string(total - fixed, 'x') + R"("})";
    }(cap - 5U);

    GIVEN("a channel pair whose server answers the first request with a body just under the cap")
    {
        auto pair = make_channel_pair(cap);
        REQUIRE(edge_body.size() < cap);
        auto handled = std::atomic<std::size_t>{0U};
        pair.server->set_request_handler([&pair, &handled, &edge_body](std::uint64_t id, std::string /*json*/) {
            if (handled.fetch_add(1U) == 0U)
            {
                pair.server->send_response(id, edge_body);
            }
            else
            {
                pair.server->send_response(id, R"({"type":"reply","ok":true})");
            }
        });
        pair.server->start();
        pair.client->start();

        WHEN("the client sends a request with a long timeout")
        {
            auto first = std::async(std::launch::async, [&] {
                return pair.client->send_request(R"({"type":"ping"})", std::chrono::seconds{120});
            });
            auto const released = first.wait_for(std::chrono::seconds{30}) == std::future_status::ready;

            THEN("the requester is released at once with no response")
            {
                REQUIRE(released);
                CHECK_FALSE(first.get().has_value());
                CHECK(pair.client->healthy());
            }
        }

        WHEN("the client sends a request body just under the cap")
        {
            auto const result = pair.client->send_request(edge_body, std::chrono::seconds{120});

            THEN("the send fails at once and the channel stays usable")
            {
                CHECK_FALSE(result.has_value());
                CHECK(pair.client->healthy());
            }
        }

        WHEN("the client sends a notification just under the cap")
        {
            auto const sent = pair.client->send_notification(edge_body);

            THEN("the failure is reported to the caller")
            {
                CHECK_FALSE(sent);
            }
        }

        WHEN("the client sends a small notification")
        {
            auto const sent = pair.client->send_notification(R"({"type":"event"})");

            THEN("the send is reported as made")
            {
                CHECK(sent);
            }
        }

        pair.server->stop();
        pair.client->stop();
    }
}

// GHSA-3p5v-vrg8-f545 (ADR-0595): a claim or key/profile query a worker relays is admitted only against a permit
// main gave the verified request it forwarded, once. Spec: server-server-api.md "Claiming one-time keys" (a claimed
// key is removed: the claim is a write, so only the requesting server's own claim may cause one).
SCENARIO("a pending request admits each relay permit of its verified request once", "[ipc][ghsa-3p5v]")
{
    GIVEN("a pending verified request carrying one relay permit")
    {
        auto pair = make_channel_pair();
        auto observed_promise = std::promise<std::uint64_t>{};
        auto observed = observed_promise.get_future();
        auto const stop = Fed12StopChannels{pair};
        pair.client->set_request_handler([&](std::uint64_t id, std::string) {
            observed_promise.set_value(id);
        });
        pair.server->start();
        pair.client->start();
        auto reply = std::async(std::launch::async, [&] {
            return pair.server->send_request(R"({"type":"fed_request"})", std::chrono::seconds{10}, "a.remote.example",
                                             std::vector<std::string>{}, std::vector<std::string>{"permit-claim"});
        });
        REQUIRE(observed.wait_for(std::chrono::seconds{3}) == std::future_status::ready);
        auto const parent = observed.get();

        WHEN("the permit is spent twice")
        {
            auto const first = pair.server->consume_pending_relay(parent, "permit-claim");
            auto const second = pair.server->consume_pending_relay(parent, "permit-claim");

            THEN("the first relay is admitted and the replay is refused")
            {
                CHECK(first);
                CHECK_FALSE(second);
            }
        }
        // A wrong guess must consume nothing, and a relay permit is not an EDU digest or the reverse.
        WHEN("another permit, an empty one, or the permit as an EDU digest is offered")
        {
            auto const absent = pair.server->consume_pending_relay(parent, "permit-forged");
            auto const empty = pair.server->consume_pending_relay(parent, "");
            auto const as_edu = pair.server->consume_pending_edu(parent, "a.remote.example", "permit-claim");
            auto const genuine = pair.server->consume_pending_relay(parent, "permit-claim");

            THEN("each is refused, and the refusals leave the genuine permit unspent")
            {
                CHECK_FALSE(absent);
                CHECK_FALSE(empty);
                CHECK_FALSE(as_edu);
                CHECK(genuine);
            }
        }
        // Main's relay handlers run on a pool, so two relays of one permit can arrive together (ADR-0595).
        WHEN("eight threads spend the permit at the same moment")
        {
            constexpr auto spenders = std::size_t{8U};
            auto start = std::latch{static_cast<std::ptrdiff_t>(spenders)};
            auto admitted = std::array<bool, spenders>{};
            {
                auto threads = std::vector<std::thread>{};
                threads.reserve(spenders);
                for (auto index = std::size_t{0U}; index < spenders; ++index)
                {
                    threads.emplace_back([&pair, &start, &admitted, parent, index] {
                        start.arrive_and_wait();
                        admitted.at(index) = pair.server->consume_pending_relay(parent, "permit-claim");
                    });
                }
                for (auto& thread : threads)
                {
                    thread.join();
                }
            }

            THEN("exactly one of them is admitted")
            {
                CHECK(std::ranges::count(admitted, true) == 1);
            }
        }
        WHEN("the permit is offered under another parent or on the worker's end of the channel")
        {
            auto const other_parent = pair.server->consume_pending_relay(parent + 1U, "permit-claim");
            auto const no_parent = pair.server->consume_pending_relay(0U, "permit-claim");
            auto const wrong_channel = pair.client->consume_pending_relay(parent, "permit-claim");
            auto const rightful = pair.server->consume_pending_relay(parent, "permit-claim");

            THEN("only the owning channel and parent admit it")
            {
                CHECK_FALSE(other_parent);
                CHECK_FALSE(no_parent);
                CHECK_FALSE(wrong_channel);
                CHECK(rightful);
            }
        }

        pair.client->send_response(parent, R"({"type":"fed_response"})");
        REQUIRE(reply.wait_for(std::chrono::seconds{3}) == std::future_status::ready);
        std::ignore = reply.get();

        WHEN("the request has completed")
        {
            THEN("its permit admits nothing")
            {
                CHECK_FALSE(pair.server->consume_pending_relay(parent, "permit-claim"));
            }
        }
    }

    // WorkerPool::handle gives no permit to an unverified request; a permit there must not count either.
    GIVEN("a pending request with a permit but no verified origin")
    {
        auto pair = make_channel_pair();
        auto observed_promise = std::promise<std::uint64_t>{};
        auto observed = observed_promise.get_future();
        auto const stop = Fed12StopChannels{pair};
        pair.client->set_request_handler([&](std::uint64_t id, std::string) {
            observed_promise.set_value(id);
        });
        pair.server->start();
        pair.client->start();
        auto reply = std::async(std::launch::async, [&] {
            return pair.server->send_request(R"({"type":"fed_request"})", std::chrono::seconds{10}, "",
                                             std::vector<std::string>{}, std::vector<std::string>{"permit-claim"});
        });
        REQUIRE(observed.wait_for(std::chrono::seconds{3}) == std::future_status::ready);
        auto const parent = observed.get();

        WHEN("the permit is offered")
        {
            auto const admitted = pair.server->consume_pending_relay(parent, "permit-claim");

            THEN("it is refused")
            {
                CHECK_FALSE(admitted);
            }
        }

        pair.client->send_response(parent, R"({"type":"fed_response"})");
        REQUIRE(reply.wait_for(std::chrono::seconds{3}) == std::future_status::ready);
        std::ignore = reply.get();
    }
}

// ADR-0734: a frame written in part leaves the peer's decryptor behind, so every later frame is unreadable. Before,
// send_response ignored the failure and the channel still reported healthy, so the supervisor kept a broken worker.
SCENARIO("A frame that cannot be written ends the channel", "[ipc][channel][c44][write-failure]")
{
    GIVEN("a channel pair whose client end has been closed")
    {
        // Closing the client's socket is the one way to make a write fail on every platform: shutting down its read
        // side fails the peer's write on Linux and FreeBSD, but NetBSD and OpenBSD keep accepting the bytes.
        auto pair = make_channel_pair();
        pair.client.reset();
        REQUIRE(pair.server->healthy());

        WHEN("the server sends a response to it")
        {
            pair.server->send_response(1U, R"({"type":"reply","ok":true})");

            THEN("the server's channel is no longer healthy")
            {
                CHECK_FALSE(pair.server->healthy());
            }
        }
        WHEN("the server sends a notification to it")
        {
            auto const sent = pair.server->send_notification(R"({"type":"room_sync","room_id":"!r:example.org"})");

            THEN("the send fails and the server's channel is no longer healthy")
            {
                CHECK_FALSE(sent);
                CHECK_FALSE(pair.server->healthy());
            }
        }
    }
    GIVEN("a channel pair with a 64 KiB frame cap")
    {
        auto pair = make_channel_pair(64U * 1024U);

        WHEN("the server is asked to send a notification over the cap, which is never encrypted")
        {
            auto const sent =
                pair.server->send_notification(R"({"type":"big","pad":")" + std::string(128U * 1024U, 'x') + R"("})");

            THEN("the send fails but the channel stays healthy")
            {
                CHECK_FALSE(sent);
                CHECK(pair.server->healthy());
            }
        }
    }
}

// ADR-0910: a frame that takes much memory to read needs a permit. Without one the frame cannot be read, and its sender
// used to wait out its whole timeout.
SCENARIO("A request frame that cannot be read for want of memory fails its sender at once",
         "[ipc][channel][memory-gate][request_response]")
{
    GIVEN("a channel pair, a request of 6 MiB, and other documents that hold the whole parse memory")
    {
        auto pair = make_channel_pair();
        auto handled = std::atomic<std::size_t>{0U};
        pair.server->set_request_handler([&pair, &handled](std::uint64_t id, std::string /*json*/) {
            ++handled;
            pair.server->send_response(id, R"({"type":"reply","ok":true})");
        });
        pair.server->start();
        pair.client->start();
        auto const large = R"({"type":"big","pad":")" + std::string(std::size_t{6U} * 1024U * 1024U, 'x') + R"("})";
        auto others =
            merovingian::core::ParseMemoryGate::process_wide().try_acquire(merovingian::core::parse_memory_budget);
        REQUIRE(others.has_value());

        WHEN("the client sends the large request with a long timeout")
        {
            auto first = std::async(std::launch::async, [&] {
                return pair.client->send_request(large, std::chrono::seconds{60});
            });
            auto const released = first.wait_for(std::chrono::seconds{30}) == std::future_status::ready;

            THEN("it fails long before its timeout and no handler sees it")
            {
                REQUIRE(released);
                CHECK_FALSE(first.get().has_value());
                CHECK(handled.load() == 0U);
            }
            AND_THEN("the channel is healthy, serves a small request meanwhile, and the large one when memory is free")
            {
                REQUIRE(released);
                CHECK(pair.client->healthy());
                CHECK(pair.server->healthy());
                CHECK(pair.client->send_request(R"({"type":"ping"})", std::chrono::seconds{30}).has_value());
                others.reset();
                CHECK(pair.client->send_request(large, std::chrono::seconds{30}).has_value());
                CHECK(handled.load() == 2U);
            }
        }

        pair.server->stop();
        pair.client->stop();
    }
}

// ADR-0910: a handler can find no memory for a frame the reader had read.
SCENARIO("A handler can fail a request at once", "[ipc][channel][request_response]")
{
    GIVEN("a channel pair whose handler fails every request")
    {
        auto pair = make_channel_pair();
        pair.server->set_request_handler([&pair](std::uint64_t id, std::string /*json*/) {
            pair.server->send_failure(id);
        });
        pair.server->start();
        pair.client->start();

        WHEN("the client sends a request with a long timeout")
        {
            auto reply = std::async(std::launch::async, [&] {
                return pair.client->send_request(R"({"type":"ping"})", std::chrono::seconds{60});
            });
            auto const released = reply.wait_for(std::chrono::seconds{30}) == std::future_status::ready;

            THEN("it has no answer long before its timeout, and the channel stays healthy")
            {
                REQUIRE(released);
                CHECK_FALSE(reply.get().has_value());
                CHECK(pair.client->healthy());
                CHECK(pair.server->healthy());
            }
        }

        pair.server->stop();
        pair.client->stop();
    }
}

// Whoever gets a frame parses it again. If the reader still held its own tree then, one frame would take two permits.
SCENARIO("A frame's permit is given back before its handler or its waiter gets the frame",
         "[ipc][channel][memory-gate]")
{
    GIVEN("a channel pair whose handler notes the parse memory held when it is called, and answers with a costly frame")
    {
        // 300,000 values cost 26 MiB, and the tree takes long enough to free that a reader which kept it is caught.
        auto values = std::string{"0"};
        for (auto index = 0U; index < 300000U; ++index)
        {
            values += ",0";
        }
        auto const costly = R"({"type":"big","values":[)" + values + "]}";
        auto const& gate = merovingian::core::ParseMemoryGate::process_wide();
        auto pair = make_channel_pair();
        auto most_at_handler = std::atomic<std::uint64_t>{0U};
        pair.server->set_request_handler([&](std::uint64_t id, std::string /*json*/) {
            most_at_handler = std::max(most_at_handler.load(), gate.held_bytes());
            pair.server->send_response(id, costly);
        });
        pair.server->start();
        pair.client->start();

        WHEN("eight costly requests are sent one after the other")
        {
            auto answered = 0U;
            auto most_at_waiter = std::uint64_t{0U};
            for (auto round = 0U; round < 8U; ++round)
            {
                auto const reply = pair.client->send_request(costly, std::chrono::seconds{30});
                most_at_waiter = std::max(most_at_waiter, gate.held_bytes());
                answered += reply.has_value() ? 1U : 0U;
            }

            THEN("neither the handler nor the waiter ever finds a permit held")
            {
                CHECK(answered == 8U);
                CHECK(most_at_handler.load() == 0U);
                CHECK(most_at_waiter == 0U);
            }
        }

        pair.server->stop();
        pair.client->stop();
    }
}
