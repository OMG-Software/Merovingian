// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/ByteHolders.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <string_view>

namespace merovingian::database
{

// The bytes that the stored invites of other servers hold: in all, for each registered domain
// (core::destination_domain) and for each server (ADR-0707, ADR-0965). By domain, because names under one domain cost
// nothing. Kept by the writers of `PersistentStore::invites`. Not thread-safe.
class RemoteInviteLedger final
{
public:
    auto charge(std::string_view server, std::uint64_t bytes) -> void;
    auto release(std::string_view server, std::uint64_t bytes) -> void;
    auto clear() -> void;

    [[nodiscard]] auto total() const noexcept -> std::uint64_t;
    [[nodiscard]] auto domains() const noexcept -> ByteHolders const&;
    // The servers of `domain`; none if it holds nothing.
    [[nodiscard]] auto servers_of(std::string_view domain) const -> ByteHolders const&;

private:
    auto change(std::string_view server, std::uint64_t bytes, bool release) -> void;

    std::uint64_t m_total{0U};
    ByteHolders m_domains{};
    std::map<std::string, ByteHolders, std::less<>> m_servers{};
};

} // namespace merovingian::database
