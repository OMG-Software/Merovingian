// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/core/DestinationDomain.hpp"

#include <catch2/catch_test_macros.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>

#include <string>
#include <string_view>
#include <utility>
#include <vector>

// ADR-0946. The dispatch worker shares its queue and its turns between domains, so a way to write one domain as many
// would give its owner as many shares.
SCENARIO("All server names of one owner have one domain", "[federation][dispatch-worker][dispatch-turns][security]")
{
    GIVEN("server names and the domain each belongs to")
    {
        // C libraries differ on a part that is only "0x": OpenBSD's reads it as 0, glibc's reads no address. Either way
        // the name has one domain, that of the address the platform reads or the one all unreadable addresses share.
        auto address = in_addr{};
        auto const bare_prefix_domain =
            ::inet_aton("1.2.3.0x", &address) != 0 ? std::string_view{"1.2.3.0/24"} : std::string_view{"ip"};
        auto const cases = std::vector<std::pair<std::string_view, std::string_view>>{
            {"evil.example",             "evil.example"     },
            {"a.evil.example",           "evil.example"     },
            {"a.b.c.evil.example",       "evil.example"     },
            {"a.evil.example:8448",      "evil.example"     },
            {"a.EVIL.Example",           "evil.example"     },
            {"a.evil.example.",          "evil.example"     },
            {"a.evil.example..",         "evil.example"     },
            // A short name under a country's top level is not one of its second levels.
            {"a.nip.io",                 "nip.io"           },
            {"b.nip.io",                 "nip.io"           },
            {"matrix.one.co.uk",         "one.co.uk"        },
            {"chat.two.co.uk",           "two.co.uk"        },
            {"MATRIX.Two.CO.UK.:8448",   "two.co.uk"        },
            {"co.uk",                    "co.uk"            },
            {"a.example.com.au",         "example.com.au"   },
            {"a.example.or.jp",          "example.or.jp"    },
            // The same labels under other countries can be somebody's registration, whose names are one owner's.
            {"m1.gob.li",                "gob.li"           },
            {"m2.gob.li",                "gob.li"           },
            {"M3.Gob.LI.:8448",          "gob.li"           },
            {"m1.com.example",           "com.example"      },
            {"m1.co.li",                 "co.li"            },
            {"localhost",                "localhost"        },
            {"192.0.2.1",                "192.0.2.0/24"     },
            {"192.0.2.99:8448",          "192.0.2.0/24"     },
            {"198.51.100.7:8448",        "198.51.100.0/24"  },
            {"[::ffff:192.0.2.1]",       "192.0.2.0/24"     },
            {"[2001:db8::1]",            "[20010db80000]/48"},
            {"[2001:DB8:0:9::1]:8448",   "[20010db80000]/48"},
            {"[2001:db8:1::1]:8448",     "[20010db80001]/48"},
            // Other ways to write an IPv4 address that a resolver takes.
            {"0x01020304",               "1.2.3.0/24"       },
            {"0x00000000001020304:8448", "1.2.3.0/24"       },
            {"0X01020304",               "1.2.3.0/24"       },
            {"1.2.3.0x4",                "1.2.3.0/24"       },
            {"1.2.3.0X4.",               "1.2.3.0/24"       },
            {"0x1.0x2.0x3.0x4",          "1.2.3.0/24"       },
            {"1.2.772",                  "1.2.3.0/24"       },
            {"16909060",                 "1.2.3.0/24"       },
            {"1.2.3.0x",                 bare_prefix_domain },
            // No address, but no name either.
            {"example.0xyz",             "ip"               },
            {"1.2.3.999",                "ip"               },
            {"[2001:db8::1::]",          "ip"               },
            {"",                         "ip"               },
        };

        WHEN("each is read")
        {
            THEN("it has that domain")
            {
                for (auto const& [name, domain] : cases)
                {
                    INFO(name);
                    REQUIRE(merovingian::core::destination_domain(name) == domain);
                }
            }
        }
    }
}
