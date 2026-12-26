// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/federation/DispatchQueueEntry.hpp"

#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Value.hpp"

#include <algorithm>
#include <charconv>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <variant>

namespace merovingian::federation
{
namespace
{

    template <typename T>
    [[nodiscard]] auto member_as(canonicaljson::Object const& object, std::string_view key) noexcept -> T const*
    {
        auto const found = std::ranges::find_if(object, [key](canonicaljson::ObjectMember const& member) {
            return member.key == key;
        });
        return found == object.end() || found->value == nullptr ? nullptr : std::get_if<T>(&found->value->storage());
    }

    // The room and the user of a membership event, or nullopt for any other event.
    [[nodiscard]] auto member_event_subject(canonicaljson::Object const& event) -> std::optional<DispatchMembership>
    {
        auto const* type = member_as<std::string>(event, "type");
        auto const* room_id = member_as<std::string>(event, "room_id");
        auto const* user_id = member_as<std::string>(event, "state_key");
        if (type == nullptr || *type != "m.room.member" || room_id == nullptr || user_id == nullptr)
        {
            return std::nullopt;
        }
        return DispatchMembership{*room_id, *user_id};
    }

    // The membership a queued invite asks for. The body holds the event under `event` (v2) or is the event (v1).
    [[nodiscard]] auto invite_subject(OutboundTransaction const& invite) -> std::optional<DispatchMembership>
    {
        auto const parsed = canonicaljson::parse_lossless(invite.body);
        auto const* body = std::get_if<canonicaljson::Object>(&parsed.value.storage());
        if (parsed.error != canonicaljson::ParseError::none || body == nullptr)
        {
            return std::nullopt;
        }
        auto const* event = member_as<canonicaljson::Object>(*body, "event");
        return member_event_subject(event != nullptr ? *event : *body);
    }

    // Each membership a `/send` sets that ends an earlier invite: every one but `invite`, whose own copy of the event
    // says nothing new.
    [[nodiscard]] auto subjects_no_longer_invited(OutboundTransaction const& sending) -> std::vector<DispatchMembership>
    {
        auto subjects = std::vector<DispatchMembership>{};
        if (!sending.body.contains("m.room.member"))
        {
            return subjects;
        }
        auto const parsed = canonicaljson::parse_lossless(sending.body);
        auto const* body = std::get_if<canonicaljson::Object>(&parsed.value.storage());
        auto const* pdus = parsed.error == canonicaljson::ParseError::none && body != nullptr
                               ? member_as<canonicaljson::Array>(*body, "pdus")
                               : nullptr;
        if (pdus == nullptr)
        {
            return subjects;
        }
        for (auto const& pdu : *pdus)
        {
            auto const* event = std::get_if<canonicaljson::Object>(&pdu.storage());
            auto subject = event != nullptr ? member_event_subject(*event) : std::nullopt;
            if (!subject.has_value())
            {
                continue;
            }
            auto const* content = member_as<canonicaljson::Object>(*event, "content");
            auto const* membership = content != nullptr ? member_as<std::string>(*content, "membership") : nullptr;
            if (membership == nullptr || *membership != "invite")
            {
                subjects.push_back(*std::move(subject));
            }
        }
        return subjects;
    }

    // Whether a `/send` has no PDU and no to-device message.
    [[nodiscard]] auto holds_replaceable_edus_only(std::string_view text) -> bool
    {
        // The body is canonical JSON made by this server: `edus` is its first key and `pdus` its last.
        if (!text.starts_with(R"({"edus":[{)") || !text.ends_with(R"("pdus":[]})"))
        {
            return false;
        }
        if (!text.contains("m.direct_to_device"))
        {
            return true;
        }
        // The text may also be in the content of an EDU, which can be a client's.
        auto const parsed = canonicaljson::parse_lossless(text);
        auto const* body = std::get_if<canonicaljson::Object>(&parsed.value.storage());
        auto const* edus = parsed.error == canonicaljson::ParseError::none && body != nullptr
                               ? member_as<canonicaljson::Array>(*body, "edus")
                               : nullptr;
        return edus != nullptr && std::ranges::none_of(*edus, [](canonicaljson::Value const& value) {
                   auto const* edu = std::get_if<canonicaljson::Object>(&value.storage());
                   auto const* type = edu == nullptr ? nullptr : member_as<std::string>(*edu, "edu_type");
                   return type != nullptr && *type == "m.direct_to_device";
               });
    }

} // namespace

auto admission_stamp(OutboundTransaction const& transaction) noexcept -> std::optional<std::uint64_t>
{
    auto const& text = transaction.origin_server_ts;
    auto value = std::uint64_t{0U};
    auto const parsed = std::from_chars(text.data(), text.data() + text.size(), value);
    if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size())
    {
        return std::nullopt;
    }
    return value;
}

auto make_dispatch_queue_entry(OutboundTransaction transaction,
                               DispatchQueueEntry const* previous) -> DispatchQueueEntry
{
    auto entry = DispatchQueueEntry{};
    entry.admitted_at = admission_stamp(transaction);
    entry.send = transaction.target.starts_with("/_matrix/federation/v1/send/");
    entry.replaceable = entry.send && holds_replaceable_edus_only(transaction.body);
    entry.slots = std::max<std::size_t>(1U, transaction.body.size() / dispatch_slot_body_bytes +
                                                (transaction.body.size() % dispatch_slot_body_bytes != 0U ? 1U : 0U));
    if (entry.send && previous != nullptr && previous->send && previous->transaction.body == transaction.body)
    {
        entry.memberships = previous->memberships;
    }
    else if (entry.send)
    {
        entry.memberships = subjects_no_longer_invited(transaction);
    }
    else if (auto subject = invite_subject(transaction); subject.has_value())
    {
        entry.memberships.push_back(*std::move(subject));
    }
    entry.transaction = std::move(transaction);
    return entry;
}

} // namespace merovingian::federation
