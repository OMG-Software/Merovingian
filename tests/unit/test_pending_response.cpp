// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// ADR-0970: a response is written as far as the socket takes it, and goes on later from the byte it had reached.

#include "merovingian/database/MediaBlobRead.hpp"
#include "merovingian/database/PersistentStoreBackend.hpp"
#include "merovingian/homeserver/HttpServeTuning.hpp"
#include "merovingian/homeserver/LocalHttpResponse.hpp"
#include "merovingian/homeserver/MediaBodyStream.hpp"
#include "merovingian/homeserver/PendingResponse.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

namespace
{

using namespace std::chrono_literals;
using merovingian::homeserver::HttpServeTuning;
using merovingian::homeserver::LocalHttpResponse;
using merovingian::homeserver::PendingResponse;
using Progress = merovingian::homeserver::PendingResponse::Progress;

[[nodiscard]] auto pattern_bytes(std::size_t size) -> std::string
{
    auto bytes = std::string(size, '\0');
    for (auto index = std::size_t{0U}; index < size; ++index)
    {
        bytes[index] = static_cast<char>((index * 31U + index / 251U) % 251U);
    }
    return bytes;
}

// A socket that takes `room` bytes before it is full.
struct Socket final
{
    [[nodiscard]] auto take(std::string_view data) -> std::optional<std::size_t>
    {
        auto const count = std::min(m_room, data.size());
        m_received.append(data.substr(0U, count));
        m_room -= count;
        return count;
    }

    auto set_room(std::size_t room) -> void
    {
        m_room = room;
    }

    [[nodiscard]] auto received() const -> std::string const&
    {
        return m_received;
    }

private:
    std::string m_received{};
    std::size_t m_room{0U};
};

[[nodiscard]] auto pending(LocalHttpResponse response, HttpServeTuning const& tuning = {}) -> PendingResponse
{
    return PendingResponse{"HEAD\r\n\r\n", std::move(response), true, tuning};
}

} // namespace

SCENARIO("A response that is taken in parts arrives whole", "[homeserver][http][adr-0970]")
{
    // None, one that goes out with the head, one of several pieces, and one of several chunks read from the database.
    auto const size = GENERATE(std::size_t{0U}, std::size_t{1000U}, std::size_t{700000U});
    auto const streamed = GENERATE(false, true);

    GIVEN("a body of " + std::to_string(size) + " bytes, " + std::string{streamed ? "streamed" : "in memory"})
    {
        auto const body = pattern_bytes(size);
        auto response = LocalHttpResponse{};
        if (streamed)
        {
            auto source = merovingian::homeserver::MediaBodyStream{};
            source.blob.backend = merovingian::database::PersistentStoreBackend::memory;
            source.blob.memory_bytes = body;
            source.size_bytes = body.size();
            response.body_stream = std::move(source);
        }
        else
        {
            response.body = body;
        }
        auto subject = pending(std::move(response));

        WHEN("the socket has room for 99991 bytes at a time")
        {
            auto socket = Socket{};
            auto progress = Progress::blocked;
            auto rounds = std::size_t{0U};
            while (progress == Progress::blocked && rounds < 100U)
            {
                ++rounds;
                socket.set_room(99991U);
                progress = subject.advance([&socket](std::string_view data) {
                    return socket.take(data);
                });
            }

            THEN("it stops when the socket is full, and no byte is lost or sent twice")
            {
                REQUIRE(progress == Progress::complete);
                REQUIRE((socket.received() == "HEAD\r\n\r\n" + body));
                REQUIRE(rounds == 1U + ((size + 8U) / 99991U));
                REQUIRE(subject.keeps_connection());
            }
        }
    }
}

SCENARIO("A response fails when the connection is lost or its time is over", "[homeserver][http][adr-0970]")
{
    GIVEN("a response whose time is 50 ms")
    {
        auto tuning = HttpServeTuning{};
        tuning.response_write_grace = 50ms;
        tuning.response_min_bytes_per_second = std::uint64_t{1024U} * 1024U * 1024U;
        auto response = LocalHttpResponse{};
        response.body = pattern_bytes(200000U);
        auto subject = pending(std::move(response), tuning);
        auto socket = Socket{};
        socket.set_room(100000U);
        auto const take = [&socket](std::string_view data) {
            return socket.take(data);
        };
        REQUIRE(subject.advance(take) == Progress::blocked);

        WHEN("the connection is lost")
        {
            auto const progress = subject.advance([](std::string_view) -> std::optional<std::size_t> {
                return std::nullopt;
            });

            THEN("it has failed")
            {
                REQUIRE(progress == Progress::failed);
            }
        }

        WHEN("the socket has room again after that time")
        {
            std::this_thread::sleep_for(80ms);
            socket.set_room(1000000U);
            auto const progress = subject.advance(take);

            THEN("it has failed, and nothing more was written")
            {
                REQUIRE(progress == Progress::failed);
                REQUIRE(socket.received().size() == 100000U);
            }
        }
    }
}

SCENARIO("A streamed response fails when its body cannot be read to the end", "[homeserver][http][adr-0970]")
{
    GIVEN("a response that promises more bytes than are stored")
    {
        auto source = merovingian::homeserver::MediaBodyStream{};
        source.blob.backend = merovingian::database::PersistentStoreBackend::memory;
        source.blob.memory_bytes = pattern_bytes(1000U);
        source.size_bytes = 2000U;
        auto response = LocalHttpResponse{};
        response.body_stream = std::move(source);
        auto subject = pending(std::move(response));

        WHEN("the socket has room for all of it")
        {
            auto socket = Socket{};
            socket.set_room(1000000U);
            auto const progress = subject.advance([&socket](std::string_view data) {
                return socket.take(data);
            });

            THEN("it has failed, so the connection is closed and the client sees that the body is short")
            {
                REQUIRE(progress == Progress::failed);
                REQUIRE(socket.received() == "HEAD\r\n\r\n");
            }
        }
    }
}
