// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/federation/DestinationDomain.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <span>

namespace merovingian::federation
{
namespace
{

    // Suffixes under which a country's registry itself gives out the names, sorted: an owner there has three labels.
    // Exact pairs, and only certain ones. The label alone does not tell: "gob" is such a level in Mexico, but "gob.li"
    // can be somebody's registration, whose owner would get a domain for each name again. A missing suffix is on the
    // safe side: all names under it count as one domain, so their owners share one part.
    constexpr auto registry_suffixes = std::array<std::string_view, 104U>{
        "ac.cn",  "ac.il",  "ac.in",   "ac.jp",  "ac.kr",  "ac.nz",  "ac.uk",  "ac.za",  "ad.jp",  "asn.au", "co.il",
        "co.in",  "co.jp",  "co.kr",   "co.nz",  "co.uk",  "co.za",  "com.ar", "com.au", "com.br", "com.cn", "com.hk",
        "com.mx", "com.pl", "com.sg",  "com.tr", "com.tw", "com.ua", "ed.jp",  "edu.ar", "edu.au", "edu.br", "edu.cn",
        "edu.hk", "edu.mx", "edu.pl",  "edu.sg", "edu.tr", "edu.tw", "edu.ua", "go.jp",  "go.kr",  "gob.ar", "gob.mx",
        "gov.au", "gov.br", "gov.cn",  "gov.hk", "gov.il", "gov.in", "gov.pl", "gov.sg", "gov.tr", "gov.tw", "gov.ua",
        "gov.uk", "gov.za", "govt.nz", "gr.jp",  "id.au",  "idv.hk", "idv.tw", "lg.jp",  "ltd.uk", "me.uk",  "ne.jp",
        "ne.kr",  "net.ar", "net.au",  "net.br", "net.cn", "net.hk", "net.il", "net.in", "net.mx", "net.nz", "net.pl",
        "net.sg", "net.tr", "net.tw",  "net.ua", "net.uk", "net.za", "or.jp",  "or.kr",  "org.ar", "org.au", "org.br",
        "org.cn", "org.hk", "org.il",  "org.in", "org.mx", "org.nz", "org.pl", "org.sg", "org.tr", "org.tw", "org.ua",
        "org.uk", "org.za", "pe.kr",   "plc.uk", "re.kr"};
    static_assert(std::ranges::is_sorted(registry_suffixes));

    // The start of the label that ends before `end`.
    [[nodiscard]] auto label_start(std::string_view host, std::size_t end) noexcept -> std::size_t
    {
        auto const dot = end == 0U ? std::string_view::npos : host.rfind('.', end - 1U);
        return dot == std::string_view::npos ? 0U : dot + 1U;
    }

    // The /24 of an IPv4 address, as "203.0.113.0/24".
    [[nodiscard]] auto ipv4_network(std::span<unsigned char const, 4U> address) -> std::string
    {
        return std::to_string(address[0U]) + '.' + std::to_string(address[1U]) + '.' + std::to_string(address[2U]) +
               ".0/24";
    }

    // The /48 of an IPv6 address, which is what one customer usually gets, as "[20010db80001]/48"; that of the IPv4
    // address if it only wraps one, or each would have two.
    [[nodiscard]] auto ipv6_network(std::array<unsigned char, 16U> const& address) -> std::string
    {
        constexpr auto mapped = std::array<unsigned char, 12U>{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0xffU, 0xffU};
        if (std::ranges::equal(std::span{address}.first<12U>(), mapped))
        {
            return ipv4_network(std::span{address}.last<4U>());
        }
        constexpr auto digits = std::string_view{"0123456789abcdef"};
        auto network = std::string{"["};
        for (auto const byte : std::span{address}.first<6U>())
        {
            network += digits[byte >> 4U];
            network += digits[byte & 0x0fU];
        }
        return network + "]/48";
    }

} // namespace

auto destination_domain(std::string_view server_name) -> std::string
{
    // An address that cannot be read. None of these is a name that can be registered, so they need no part of their
    // own.
    constexpr auto other_address = std::string_view{"ip"};
    if (server_name.starts_with('['))
    {
        auto const address = std::string{server_name.substr(1U, server_name.find(']') - 1U)};
        auto bytes = std::array<unsigned char, 16U>{};
        return ::inet_pton(AF_INET6, address.c_str(), bytes.data()) == 1 ? ipv6_network(bytes)
                                                                         : std::string{other_address};
    }
    auto lowered = std::string{server_name.substr(0U, server_name.find(':'))};
    std::ranges::transform(lowered, lowered.begin(), [](char character) {
        return character >= 'A' && character <= 'Z' ? static_cast<char>(character - 'A' + 'a') : character;
    });
    auto host = std::string_view{lowered};
    while (host.ends_with('.'))
    {
        host.remove_suffix(1U);
    }
    auto const top = label_start(host, host.size());
    auto const top_label = host.substr(top);
    // No top-level domain is a number, so this is an IPv4 address. Read as the resolver does, which also takes fewer
    // than four parts and parts in hexadecimal: one address has very many such names.
    if (top_label.starts_with("0x") || std::ranges::all_of(top_label, [](char character) {
            return character >= '0' && character <= '9';
        }))
    {
        auto address = in_addr{};
        return ::inet_aton(std::string{host}.c_str(), &address) != 0
                   ? ipv4_network(std::bit_cast<std::array<unsigned char, 4U>>(address))
                   : std::string{other_address};
    }
    if (top == 0U)
    {
        return std::string{host};
    }
    auto const second = label_start(host, top - 1U);
    auto const wider = second > 0U && std::ranges::binary_search(registry_suffixes, host.substr(second));
    return std::string{host.substr(wider ? label_start(host, second - 1U) : second)};
}

} // namespace merovingian::federation
