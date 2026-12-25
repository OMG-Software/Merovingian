// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/sync/SlidingSyncConnectionKey.hpp"

#include <charconv>
#include <cstddef>
#include <system_error>

namespace merovingian::sync
{
namespace
{

    [[nodiscard]] auto with_length(std::string_view text) -> std::string
    {
        return std::to_string(text.size()) + ':' + std::string{text};
    }

} // namespace

auto sliding_sync_user_prefix(std::string_view user) -> std::string
{
    return with_length(user);
}

auto sliding_sync_device_prefix(std::string_view user, std::string_view device_id) -> std::string
{
    return with_length(user) + with_length(device_id);
}

auto sliding_sync_connection_key(std::string_view user, std::string_view device_id, std::string_view conn_id)
    -> std::string
{
    return sliding_sync_device_prefix(user, device_id) + with_length(conn_id);
}

auto sliding_sync_user_prefix_of(std::string_view key) -> std::string_view
{
    auto length = std::size_t{0U};
    auto const [end, error] = std::from_chars(key.data(), key.data() + key.size(), length);
    auto const digits = static_cast<std::size_t>(end - key.data());
    if (error != std::errc{} || digits >= key.size() || key[digits] != ':' || length > key.size() - digits - 1U)
    {
        return key;
    }
    return key.substr(0U, digits + 1U + length);
}

} // namespace merovingian::sync
