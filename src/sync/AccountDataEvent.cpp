// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/sync/AccountDataEvent.hpp"

#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/SerializedJson.hpp"

#include <optional>
#include <stdexcept>
#include <utility>
#include <variant>

namespace merovingian::sync
{
namespace
{

    // The content is stored as the client sent it and answered in canonical form, so its tree is needed, for one row at
    // a time. Account data is never signed: the general parser keeps fractional numbers such as m.tag's `order`.
    [[nodiscard]] auto content_value(std::string const& content_json) -> canonicaljson::Value
    {
        auto const parsed = canonicaljson::parse_json(content_json);
        if (parsed.error == canonicaljson::ParseError::memory_unavailable)
        {
            // `{}` would tell the client that its data is gone. The dispatcher answers 429 (ADR-0910).
            throw std::runtime_error{"no memory to read stored account data now"};
        }
        if (parsed.error == canonicaljson::ParseError::none &&
            std::holds_alternative<canonicaljson::Object>(parsed.value.storage()))
        {
            if (auto text = canonicaljson::SerializedJson::from_value(parsed.value); text.has_value())
            {
                return canonicaljson::Value{std::move(*text)};
            }
        }
        return canonicaljson::Value{canonicaljson::Object{}};
    }

} // namespace

auto account_data_event_json(AccountDataEvent event) -> canonicaljson::Value
{
    auto members = canonicaljson::Object{};
    members.push_back(canonicaljson::make_member("type", canonicaljson::Value{std::move(event.event_type)}));
    members.push_back(canonicaljson::make_member("content", content_value(event.content_json)));
    return canonicaljson::Value{std::move(members)};
}

} // namespace merovingian::sync
