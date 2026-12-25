// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/canonicaljson/Value.hpp"

#include <string>

namespace merovingian::sync
{

// One row of account data for a response: its type and its content as stored. A sync copies it with runtime.mutex held
// and turns it into JSON after it has let the mutex go (ADR-0932).
struct AccountDataEvent final
{
    std::string event_type{};
    std::string content_json{};
};

// `{"type": ..., "content": ...}`, with the content as text, so it never costs the memory of its tree in the response.
// Content that is not a JSON object is answered as `{}`.
[[nodiscard]] auto account_data_event_json(AccountDataEvent event) -> canonicaljson::Value;

} // namespace merovingian::sync
