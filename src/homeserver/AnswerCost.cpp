// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/AnswerCost.hpp"

#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/homeserver/StateEventRefs.hpp"

#include <cstdint>
#include <initializer_list>
#include <string_view>

namespace merovingian::homeserver
{
namespace
{

    // The members that the client form adds to a stored document, and the bookkeeping of the row until it is written.
    constexpr auto document_overhead_bytes = std::uint64_t{384U};
    constexpr auto added_text_bytes = document_overhead_bytes / 2U;
    constexpr auto copied_copies = std::uint64_t{3U};
    constexpr auto state_event_copies = std::uint64_t{2U};
    constexpr auto finished_text_copies = std::uint64_t{2U};

} // namespace

auto AnswerCost::add_copied(std::string_view json, std::initializer_list<std::string_view> names) -> void
{
    auto text_bytes = std::uint64_t{json.size()};
    for (auto const name : names)
    {
        text_bytes += canonicaljson::json_string_bytes(name);
    }
    m_bytes += (text_bytes * copied_copies) + document_overhead_bytes;
    m_body_bytes += text_bytes + added_text_bytes;
}

auto AnswerCost::add_state_events(StateEventRefs const& refs) -> void
{
    m_bytes += (refs.text_bytes() * state_event_copies) + (refs.refs().size() * document_overhead_bytes);
    m_body_bytes += refs.text_bytes() + (refs.refs().size() * added_text_bytes);
}

auto AnswerCost::add_text(std::uint64_t text_bytes) -> void
{
    m_bytes += text_bytes * finished_text_copies;
    m_body_bytes += text_bytes;
}

auto AnswerCost::bytes() const noexcept -> std::uint64_t
{
    return m_bytes;
}

auto AnswerCost::body_bytes() const noexcept -> std::uint64_t
{
    return m_body_bytes;
}

} // namespace merovingian::homeserver
