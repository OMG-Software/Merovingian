// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// How the senders of retained PDUs share the table's limits (ADR-0896).

#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/homeserver/DeferredPduShares.hpp"
#include "merovingian/homeserver/PduRecoveryLedger.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace
{

using merovingian::database::max_deferred_pdu_json_bytes;
using merovingian::database::max_deferred_pdus_per_room;
using merovingian::database::max_deferred_pdus_total;
using merovingian::database::PersistentDeferredPdu;
using merovingian::homeserver::deferred_pdus_to_replace;
using merovingian::homeserver::PduRecoveryLedger;
using merovingian::homeserver::server_name_host;

using Rows = std::vector<PersistentDeferredPdu>;

// Adds a row of `origin`, newer than every other.
auto add(Rows& rows, std::string const& origin, std::string const& room, std::size_t bytes = 100U) -> void
{
    auto const number = std::to_string(rows.size());
    rows.push_back({"$" + number, room, origin, std::string(bytes, 'x'), static_cast<std::int64_t>(rows.size()), 0U});
}

[[nodiscard]] auto newcomer(std::string const& origin, std::string const& room,
                            std::size_t bytes = 100U) -> PersistentDeferredPdu
{
    return {"$new", room, origin, std::string(bytes, 'x'), 1000000, 0U};
}

[[nodiscard]] auto to_replace(Rows const& rows, PersistentDeferredPdu const& row,
                              std::string_view trusted = {}) -> std::optional<std::vector<std::string>>
{
    return deferred_pdus_to_replace(rows, row, [trusted](std::string_view domain) {
        return domain == trusted;
    });
}

using Gone = std::vector<std::string>;

} // namespace

SCENARIO("A sender with fewer retained PDUs replaces the newest of the one with the most",
         "[homeserver][deferred_pdu][security]")
{
    GIVEN("a room with one free place")
    {
        auto rows = Rows{};
        for (auto count = std::size_t{1U}; count < max_deferred_pdus_per_room; ++count)
        {
            add(rows, "big.example", "!room");
        }

        WHEN("any sender asks")
        {
            THEN("nothing has to go")
            {
                CHECK(to_replace(rows, newcomer("big.example", "!room")) == Gone{});
            }
        }
    }

    GIVEN("a full room of one large and one small sender, the small one's PDU being the newest")
    {
        auto rows = Rows{};
        for (auto count = std::size_t{1U}; count < max_deferred_pdus_per_room; ++count)
        {
            add(rows, "big.example", "!room");
        }
        add(rows, "small.example", "!room");
        auto const newest_of_big = rows[rows.size() - 2U].event_id;

        WHEN("each asks for one more there, and the large one in another room")
        {
            THEN("the small one gets it from the large one, which is refused only there")
            {
                CHECK(to_replace(rows, newcomer("small.example", "!room")) == Gone{newest_of_big});
                CHECK(to_replace(rows, newcomer("new.example", "!room")) == Gone{newest_of_big});
                CHECK(to_replace(rows, newcomer("big.example", "!room")) == std::nullopt);
                CHECK(to_replace(rows, newcomer("big.example", "!other")) == Gone{});
            }
        }
    }

    GIVEN("a full table, in many rooms")
    {
        auto rows = Rows{};
        for (auto count = std::size_t{0U}; count < max_deferred_pdus_total; ++count)
        {
            add(rows, count % 4U == 0U ? "b.example" : "a.example", "!room" + std::to_string(count));
        }

        WHEN("a new sender asks")
        {
            THEN("the newest of the largest goes")
            {
                CHECK(to_replace(rows, newcomer("new.example", "!new")) == Gone{rows.back().event_id});
                CHECK(to_replace(rows, newcomer("a.example", "!new")) == std::nullopt);
            }
        }
    }

    GIVEN("as many bytes of PDUs as there may be, of one sender")
    {
        auto rows = Rows{};
        for (auto count = 0; count < 256; ++count)
        {
            add(rows, "a.example", "!room" + std::to_string(count), max_deferred_pdu_json_bytes / 256U);
        }

        WHEN("another sends one a little larger than each of those")
        {
            THEN("as many go as it needs")
            {
                CHECK(to_replace(rows, newcomer("b.example", "!new", max_deferred_pdu_json_bytes / 256U + 1U)) ==
                      Gone{"$255", "$254"});
                CHECK(to_replace(rows, newcomer("a.example", "!new", 1U)) == std::nullopt);
                CHECK(to_replace({}, newcomer("a.example", "!new", max_deferred_pdu_json_bytes + 1U)) == std::nullopt);
            }
        }
    }
}

SCENARIO("The only retained PDU of a server does not give way", "[homeserver][deferred_pdu][security]")
{
    GIVEN("a room filled by one PDU of each of as many servers")
    {
        auto rows = Rows{};
        while (rows.size() < max_deferred_pdus_per_room)
        {
            add(rows, "server" + std::to_string(rows.size()) + ".example", "!room");
        }
        auto const newest = rows.back().event_id;

        WHEN("a further server sends one, and one of them another")
        {
            THEN("the new one is refused, because this server has answered for all the others")
            {
                CHECK(to_replace(rows, newcomer("new.example", "!room")) == std::nullopt);
                CHECK(to_replace(rows, newcomer("server50.example", "!room")) == std::nullopt);
            }
        }

        WHEN("a server that is known to answer sends one, and then another of them is known too")
        {
            THEN("the newest of the others gives way to it, and one that is known itself does not")
            {
                CHECK(to_replace(rows, newcomer("known.example", "!room"), "known.example") == Gone{newest});
                CHECK(to_replace(rows, newcomer("new.example", "!room"), "server7.example") == std::nullopt);
            }
        }

        WHEN("one of them has a second PDU there, and a third")
        {
            rows[10U].origin = "server20.example";
            auto const two = to_replace(rows, newcomer("new.example", "!room"));
            auto const two_for_second = to_replace(rows, newcomer("server50.example", "!room"));
            rows[30U].origin = "server20.example";
            auto const three_for_second = to_replace(rows, newcomer("server50.example", "!room"));

            THEN("its newest gives way, but only to a server that has fewer even with the new one")
            {
                CHECK(two == Gone{"$20"});
                CHECK(two_for_second == std::nullopt);
                CHECK(three_for_second == Gone{"$30"});
            }
        }
    }

    GIVEN("a full table of one PDU of each server, one of them of half a mebibyte less than the most JSON")
    {
        auto rows = Rows{};
        while (rows.size() + 1U < max_deferred_pdus_total)
        {
            add(rows, "server" + std::to_string(rows.size()) + ".example", "!room" + std::to_string(rows.size()));
        }
        add(rows, "large.example", "!large", max_deferred_pdu_json_bytes - 524288U);

        WHEN("a new server asks, for a place and for bytes")
        {
            auto const place = to_replace(rows, newcomer("new.example", "!new"));
            rows.resize(rows.size() / 2U);
            add(rows, "large.example", "!large", max_deferred_pdu_json_bytes - 524288U);
            auto const bytes = to_replace(rows, newcomer("new.example", "!new", 1048576U));

            THEN("it is refused both")
            {
                CHECK(place == std::nullopt);
                CHECK(bytes == std::nullopt);
            }
        }
    }
}

SCENARIO("Many domains with one retained PDU each do not push out a server that answers",
         "[homeserver][deferred_pdu][security]")
{
    GIVEN("a room filled by eight PDUs of a trusted server and then by one of each of many domains")
    {
        auto rows = Rows{};
        for (auto count = 0; count < 8; ++count)
        {
            add(rows, "known.example", "!room");
        }
        while (rows.size() < max_deferred_pdus_per_room)
        {
            add(rows, "flood" + std::to_string(rows.size()) + ".example", "!room");
        }
        auto const newest = rows.back().event_id;

        WHEN("a further domain sends one, a domain of the flood another, and the trusted server a ninth")
        {
            THEN("all are refused, the trusted server at its share")
            {
                CHECK(to_replace(rows, newcomer("new.example", "!room"), "known.example") == std::nullopt);
                CHECK(to_replace(rows, newcomer("flood50.example", "!room"), "known.example") == std::nullopt);
                CHECK(to_replace(rows, newcomer("known.example", "!room"), "known.example") == std::nullopt);
            }
        }

        WHEN("the trusted server has seven and sends an eighth")
        {
            rows.front().origin = "other.example";

            THEN("the flood's newest goes")
            {
                CHECK(to_replace(rows, newcomer("known.example", "!room"), "known.example") == Gone{newest});
            }
        }
    }
}

SCENARIO("What the ledger of recoveries knows of a server counts for its domain in the limits",
         "[homeserver][deferred_pdu][pdu_recovery][security]")
{
    GIVEN("a room filled by eight PDUs of a server that has answered and then by one of each of many domains")
    {
        // A name, an IPv4 address, whose domain is its /24, and an IPv6 address, whose domain is its /48.
        auto const server = GENERATE(as<std::string>{}, "known.example", "203.0.113.9:8448", "[2001:db8::1]");
        CAPTURE(server);
        auto const now = PduRecoveryLedger::Clock::time_point{} + std::chrono::hours{1000};
        auto ledger = PduRecoveryLedger{};
        REQUIRE(ledger.try_begin(server, PduRecoveryLedger::Work::retry_job, 4U, std::chrono::seconds{45}, now)
                    .has_value());
        ledger.finish(server, PduRecoveryLedger::Work::retry_job, PduRecoveryLedger::Outcome::in_time,
                      std::chrono::milliseconds{0}, now);
        auto const replaced_by = [&ledger, now](Rows const& rows, PersistentDeferredPdu const& row) {
            return deferred_pdus_to_replace(rows, row, [&ledger, now](std::string_view domain) {
                return ledger.has_trusted_name(domain, now);
            });
        };
        auto rows = Rows{};
        for (auto count = 0; count < 8; ++count)
        {
            add(rows, server, "!room");
        }
        while (rows.size() < max_deferred_pdus_per_room)
        {
            add(rows, "flood" + std::to_string(rows.size()) + ".example", "!room");
        }
        auto const newest = rows.back().event_id;

        WHEN("a domain nothing is known of sends one")
        {
            THEN("it is refused, and the server loses none")
            {
                CHECK(replaced_by(rows, newcomer("new.example", "!room")) == std::nullopt);
            }
        }

        WHEN("the server has seven and sends an eighth")
        {
            rows.front().origin = "other.example";

            THEN("the newest of the many domains goes")
            {
                CHECK(replaced_by(rows, newcomer(server, "!room")) == Gone{newest});
            }
        }
    }
}

SCENARIO("Servers of different owners in one domain share its part by host", "[homeserver][deferred_pdu]")
{
    GIVEN("a room filled by one bare IP address under many ports")
    {
        auto rows = Rows{};
        for (auto count = std::size_t{0U}; count < max_deferred_pdus_per_room; ++count)
        {
            add(rows, "203.0.113.9:" + std::to_string(9000U + count), "!room");
        }

        WHEN("another address of its network asks, and the same one again")
        {
            THEN("the first replaces a PDU of the other address, the second is refused")
            {
                CHECK(to_replace(rows, newcomer("203.0.113.7", "!room")) == Gone{rows.back().event_id});
                CHECK(to_replace(rows, newcomer("203.0.113.9", "!room")) == std::nullopt);
            }
        }
    }

    GIVEN("server names of every form")
    {
        WHEN("their hosts are read")
        {
            THEN("the port is gone and an IPv6 address stays whole")
            {
                CHECK(server_name_host("a.example:8448") == "a.example");
                CHECK(server_name_host("a.example") == "a.example");
                CHECK(server_name_host("[2001:db8::1]:8448") == "[2001:db8::1]");
                CHECK(server_name_host("[2001:db8::1]") == "[2001:db8::1]");
                CHECK(server_name_host("[broken") == "[broken");
            }
        }
    }
}
