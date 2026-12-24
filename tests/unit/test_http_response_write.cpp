// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// How long a peer may take to receive a response (ADR-0937, security audit M-08). An answer with much stored data
// holds a share of the memory all such answers may take until it is written, so a peer that reads a few bytes at a
// time must not be able to keep it.

#include "merovingian/http/ResponseWrite.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

using merovingian::http::response_write_allowance;
using merovingian::http::response_write_piece_bytes;
using merovingian::http::write_in_pieces;

SCENARIO("the time to take a response grows with its size", "[http][response-write][adr-0937]")
{
    GIVEN("a link of 1 Mbit/s, which carries 125,000 bytes in a second")
    {
        constexpr auto link_bytes_per_second = std::size_t{125'000U};

        WHEN("the allowance of bodies from nothing to a large room is taken")
        {
            THEN("a small body has a minute, and every body up to 160 MB has longer than the link needs")
            {
                STATIC_REQUIRE(response_write_allowance(0U) == std::chrono::seconds{60});
                STATIC_REQUIRE(response_write_allowance(std::uint64_t{128U} * 1024U) == std::chrono::seconds{61});
                for (auto const megabytes : {1U, 5U, 36U, 143U, 160U})
                {
                    auto const bytes = std::size_t{megabytes} * 1'000'000U;
                    auto const needed = std::chrono::seconds{bytes / link_bytes_per_second};
                    REQUIRE(response_write_allowance(bytes) >= needed);
                }
            }
        }
    }
}

SCENARIO("a response is written in pieces until its time is over", "[http][response-write][adr-0937]")
{
    GIVEN("a body of three pieces and a bit")
    {
        auto const body = std::string((3U * response_write_piece_bytes) + 7U, 'b');
        auto taken = std::string{};

        WHEN("the peer takes all it is given")
        {
            auto largest = std::size_t{0U};
            auto const written = write_in_pieces(
                body,
                [&](std::string_view piece) {
                    largest = std::max(largest, piece.size());
                    taken.append(piece);
                    return static_cast<std::ptrdiff_t>(piece.size());
                },
                [] {
                    return false;
                });

            THEN("it has the body, and no write was given more than one piece")
            {
                REQUIRE(written);
                REQUIRE(taken == body);
                REQUIRE(largest == response_write_piece_bytes);
            }
        }
        WHEN("the peer takes one byte at a time and the time is over after ten writes")
        {
            auto writes = std::size_t{0U};
            auto const written = write_in_pieces(
                body,
                [&](std::string_view) {
                    ++writes;
                    return std::ptrdiff_t{1};
                },
                [&] {
                    return writes == 10U;
                });

            THEN("the write ends there: a byte taken does not start the time again")
            {
                REQUIRE(!written);
                REQUIRE(writes == 10U);
            }
        }
        WHEN("the peer goes after the first piece")
        {
            auto const written = write_in_pieces(
                body,
                [&](std::string_view piece) {
                    if (!taken.empty())
                    {
                        return std::ptrdiff_t{-1};
                    }
                    taken.append(piece);
                    return static_cast<std::ptrdiff_t>(piece.size());
                },
                [] {
                    return false;
                });

            THEN("the write has failed")
            {
                REQUIRE(!written);
                REQUIRE(taken.size() == response_write_piece_bytes);
            }
        }
    }
}
