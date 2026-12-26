// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace merovingian::crypto
{

// Compute a libsodium generichash over the supplied pieces and return the digest
// as lowercase hex. Returns std::nullopt on libsodium failure. The optional key
// argument enables domain-separated hashes; pass an empty span for an unkeyed hash.
[[nodiscard]] auto generic_hash(std::span<std::string_view const> pieces, std::span<std::uint8_t const> key = {})
    -> std::optional<std::string>;

// Compute a libsodium generichash over the supplied pieces and return the raw
// digest bytes. Returns std::nullopt on libsodium failure. The optional key
// argument enables domain-separated hashes; pass an empty span for an unkeyed hash.
[[nodiscard]] auto generic_hash_bytes(std::span<std::string_view const> pieces, std::span<std::uint8_t const> key = {})
    -> std::optional<std::vector<std::uint8_t>>;

// Compute a single libsodium generichash over one contiguous input and return the
// digest as lowercase hex. Returns std::nullopt on libsodium failure.
[[nodiscard]] auto hash_bytes_to_hex(std::string_view input) -> std::optional<std::string>;

// The first 128 bits of a libsodium generichash (BLAKE2b), to tell texts apart that others chose: nobody can find two
// with the same one. For comparing within this process only, as the order of the bytes is the machine's. Returns
// std::nullopt on libsodium failure.
using Digest128 = std::array<std::uint64_t, 2U>;
[[nodiscard]] auto digest_128(std::string_view input) -> std::optional<Digest128>;

} // namespace merovingian::crypto
