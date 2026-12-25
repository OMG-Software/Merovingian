// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// ADR-0982: which server names a decision on a remote file treats as one server.

#include "merovingian/homeserver/RemoteMediaDecision.hpp"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <string>
#include <string_view>
#include <utility>

SCENARIO("Every spelling of one server has one canonical media server name", "[media][remote][remote-moderation]")
{
    using merovingian::homeserver::canonical_media_server_name;

    GIVEN("spellings of a DNS name, an IPv4 address and an IPv6 address")
    {
        auto const spellings = std::array{
            std::pair{std::string_view{"peer.example.org"},
                      std::array{std::string_view{"PEER.example.org"}, std::string_view{"peer.example.org."},
                                 std::string_view{"peer.example.org:8448"}, std::string_view{"peer.example.org:08448"},
                                 std::string_view{"peer.example.org.:08448"}}},
            std::pair{std::string_view{"peer.example.org:443"},
                      std::array{std::string_view{"peer.example.org:443"}, std::string_view{"peer.example.org:0443"},
                                 std::string_view{"peer.example.org:00443"}, std::string_view{"peer.example.org.:443"},
                                 std::string_view{"Peer.example.org:0443"}}  },
            std::pair{std::string_view{"8.0.0.1"},
                      std::array{std::string_view{"8.0.0.1:8448"}, std::string_view{"010.0.0.1"},
                                 std::string_view{"0X8.0.0.1"}, std::string_view{"8.1"},
                                 std::string_view{"134217729"}}              },
            std::pair{std::string_view{"[2001:db8::1]"},
                      std::array{std::string_view{"[2001:DB8::1]"}, std::string_view{"[2001:0db8::0001]"},
                                 std::string_view{"[2001:db8:0:0:0:0:0:1]"}, std::string_view{"[2001:db8::0:1]:08448"},
                                 std::string_view{"[2001:db8::0.0.0.1]"}}    },
            std::pair{std::string_view{"8.0.0.1:443"},
                      std::array{std::string_view{"[::ffff:8.0.0.1]:443"}, std::string_view{"[::FFFF:800:1]:0443"},
                                 std::string_view{"[0:0:0:0:0:ffff:8.0.0.1]:443"}, std::string_view{"8.0.0.1.:443"},
                                 std::string_view{"8.0.1:0443"}}             },
        };

        WHEN("each is made canonical")
        {
            THEN("all spellings of a server give its one name, which is canonical itself")
            {
                for (auto const& [canonical, written] : spellings)
                {
                    CHECK(canonical_media_server_name(canonical) == canonical);
                    for (auto const name : written)
                    {
                        INFO(name);
                        CHECK(canonical_media_server_name(name) == canonical);
                    }
                }
            }
        }
    }

    GIVEN("names of different servers")
    {
        WHEN("they are made canonical")
        {
            THEN("another host or port stays another server")
            {
                CHECK(canonical_media_server_name("example.org:8449") == "example.org:8449");
                CHECK(canonical_media_server_name("example.org:84480") == "example.org:84480");
                CHECK(canonical_media_server_name("a.example.org") == "a.example.org");
                CHECK(canonical_media_server_name("1.example.org") == "1.example.org");
                CHECK(canonical_media_server_name("[2001:db8::2]") != canonical_media_server_name("[2001:db8::1]"));
            }
        }
    }

    GIVEN("text that names no server")
    {
        WHEN("it is made canonical")
        {
            THEN("it is kept, and is no server's canonical name")
            {
                for (auto const name : {std::string_view{""}, std::string_view{"."}, std::string_view{"["},
                                        std::string_view{"[]"}, std::string_view{"[::1%25lo]"}, std::string_view{":"},
                                        std::string_view{"a.example.org:"}, std::string_view{"a.example.org:+8448"},
                                        std::string_view{"a.example.org:8448x"}, std::string_view{"a.example.org.."}})
                {
                    INFO(name);
                    CHECK(canonical_media_server_name(name) != "a.example.org");
                }
            }
        }
    }
}
