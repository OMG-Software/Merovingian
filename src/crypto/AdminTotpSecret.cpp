// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/crypto/AdminTotpSecret.hpp"

#include "merovingian/crypto/Encoding.hpp"
#include "merovingian/crypto/MasterKey.hpp"
#include "merovingian/crypto/SecretBox.hpp"
#include "merovingian/crypto/SecretBoxCiphertext.hpp"
#include "merovingian/crypto/SecretBoxKey.hpp"
#include "merovingian/crypto/Totp.hpp"

#include <sodium.h>

#include <algorithm>
#include <array>
#include <new>
#include <string>
#include <utility>

namespace merovingian::crypto
{

namespace
{

    // Its own label: the key that seals a TOTP secret is never the key of any other purpose.
    constexpr auto k_context = std::string_view{"merovingian:admin-totp-secretbox:1"};
    // The label as the bytes libsodium takes, built at compile time.
    constexpr auto k_context_bytes = [] {
        auto bytes = std::array<unsigned char, k_context.size()>{};
        std::ranges::copy(k_context, bytes.begin());
        return bytes;
    }();

    [[nodiscard]] auto sodium_is_ready() noexcept -> bool
    {
        static auto const ready = sodium_init() >= 0;
        return ready;
    }

    // ISO-7: the bytes come from one open of the file. The key is returned to the caller and dropped with it.
    [[nodiscard]] auto derive_admin_totp_key(std::string_view master_key_file) -> std::optional<SecretBoxKey>
    {
        if (master_key_file.empty() || !sodium_is_ready())
        {
            return std::nullopt;
        }
        auto const opened = open_master_key_file(master_key_file);
        if (!opened.has_value())
        {
            return std::nullopt;
        }
        auto const material = load_master_key_material(*opened);
        if (!material.has_value() || material->bytes().empty())
        {
            return std::nullopt;
        }
        auto key = SecretBoxKey{};
        auto const bytes = material->bytes();
        if (crypto_generichash(key.bytes.data(), key.bytes.size(), bytes.data(), bytes.size(),
                               k_context_bytes.data(), k_context_bytes.size()) != 0)
        {
            return std::nullopt;
        }
        return key;
    }

} // namespace

auto generate_admin_totp_secret() -> std::optional<core::SecretBuffer>
try
{
    if (!sodium_is_ready())
    {
        return std::nullopt;
    }
    auto secret = core::SecretBuffer{totp_secret_bytes};
    randombytes_buf(secret.bytes().data(), secret.bytes().size());
    return secret;
}
catch (std::bad_alloc const&)
{
    return std::nullopt;
}

auto seal_admin_totp_secret(std::span<std::uint8_t const> secret, std::string_view master_key_file)
    -> std::optional<std::string>
try
{
    if (secret.empty())
    {
        return std::nullopt;
    }
    auto const key = derive_admin_totp_key(master_key_file);
    if (!key.has_value())
    {
        return std::nullopt;
    }
    auto const sealed = secret_box_encrypt(secret, *key);
    if (!sealed.has_value())
    {
        return std::nullopt;
    }
    // The sealed bytes are ciphertext, so a plain copy is safe.
    auto const encoded = base64_urlsafe_encode(std::string{sealed->bytes.begin(), sealed->bytes.end()});
    if (!encoded.has_value())
    {
        return std::nullopt;
    }
    return std::string{admin_totp_storage_prefix} + *encoded;
}
catch (std::bad_alloc const&)
{
    return std::nullopt;
}

auto open_admin_totp_secret(std::string_view stored, std::string_view master_key_file)
    -> std::optional<core::SecretBuffer>
try
{
    if (!stored.starts_with(admin_totp_storage_prefix))
    {
        return std::nullopt;
    }
    auto const decoded = base64_urlsafe_decode(stored.substr(admin_totp_storage_prefix.size()));
    if (!decoded.has_value())
    {
        return std::nullopt;
    }
    auto const key = derive_admin_totp_key(master_key_file);
    if (!key.has_value())
    {
        return std::nullopt;
    }
    auto ciphertext = SecretBoxCiphertext{};
    ciphertext.bytes.assign(decoded->begin(), decoded->end());
    auto opened = secret_box_decrypt(ciphertext, *key);
    if (!opened.has_value() || opened->bytes().size() != totp_secret_bytes)
    {
        return std::nullopt;
    }
    return opened;
}
catch (std::bad_alloc const&)
{
    return std::nullopt;
}

} // namespace merovingian::crypto
