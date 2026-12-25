// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/homeserver/PasswordResetSid.hpp"

#include "merovingian/crypto/ConstantTime.hpp"
#include "merovingian/crypto/GenericHash.hpp"
#include "merovingian/crypto/Random.hpp"

#include <array>
#include <charconv>
#include <cstddef>
#include <system_error>

namespace merovingian::homeserver
{

namespace
{

    // The labels keep these hashes apart from every other use of the deployment's pagination token key, as the sliding
    // sync `pos` binding's does (ADR-0866): no other input to that key starts with one of them.
    constexpr auto address_label = std::string_view{"merovingian.password_reset.address.v1"};
    constexpr auto sid_label = std::string_view{"merovingian.password_reset.sid.v1"};

    // `<issued at><nonce><address hash><mac>`, all in lower-case hex.
    constexpr auto time_digits = std::size_t{16U};
    constexpr auto nonce_bytes = std::size_t{16U};
    constexpr auto hash_digits = std::size_t{64U};
    constexpr auto body_digits = time_digits + nonce_bytes * 2U + hash_digits;

    [[nodiscard]] auto mac_of(std::string_view body, std::string_view client_secret, std::span<std::uint8_t const> key)
        -> std::optional<std::string>
    {
        if (key.empty())
        {
            return std::nullopt;
        }
        // The body has a fixed length, so the pieces cannot be split another way.
        auto const pieces = std::array<std::string_view, 3U>{sid_label, body, client_secret};
        return crypto::generic_hash(pieces, key);
    }

    [[nodiscard]] auto hex_time(std::uint64_t value) -> std::string
    {
        auto digits = std::array<char, time_digits>{};
        auto const written = std::to_chars(digits.data(), digits.data() + digits.size(), value, 16);
        auto const text = std::string_view{digits.data(), written.ptr};
        return std::string(time_digits - text.size(), '0') + std::string{text};
    }

} // namespace

auto password_reset_address_hash(std::string_view address, std::span<std::uint8_t const> key)
    -> std::optional<std::string>
{
    if (key.empty())
    {
        return std::nullopt;
    }
    auto const pieces = std::array<std::string_view, 2U>{address_label, address};
    return crypto::generic_hash(pieces, key);
}

auto make_password_reset_sid(PasswordResetSid const& content, std::string_view client_secret,
                             std::span<std::uint8_t const> key) -> std::optional<std::string>
{
    auto const nonce = crypto::secure_random_hex(nonce_bytes);
    if (!nonce.has_value() || content.address_hash.size() != hash_digits)
    {
        return std::nullopt;
    }
    auto const sid = hex_time(content.issued_at_ms) + *nonce + content.address_hash;
    auto const mac = mac_of(sid, client_secret, key);
    if (!mac.has_value())
    {
        return std::nullopt;
    }
    return sid + *mac;
}

auto read_password_reset_sid(std::string_view sid, std::string_view client_secret, std::span<std::uint8_t const> key)
    -> std::optional<PasswordResetSid>
{
    if (sid.size() != body_digits + hash_digits)
    {
        return std::nullopt;
    }
    auto const body = sid.substr(0U, body_digits);
    auto const mac = mac_of(body, client_secret, key);
    if (!mac.has_value() || !crypto::constant_time_equal_variable_length(*mac, sid.substr(body_digits)))
    {
        return std::nullopt;
    }
    auto content = PasswordResetSid{};
    auto const time = body.substr(0U, time_digits);
    auto const read = std::from_chars(time.data(), time.data() + time.size(), content.issued_at_ms, 16);
    if (read.ec != std::errc{} || read.ptr != time.data() + time.size())
    {
        return std::nullopt;
    }
    content.address_hash = std::string{body.substr(time_digits + nonce_bytes * 2U)};
    return content;
}

} // namespace merovingian::homeserver
