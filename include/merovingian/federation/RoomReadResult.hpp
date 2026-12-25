// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/federation/RoomReadStatus.hpp"

#include <string>
#include <string_view>

namespace merovingian::federation
{

struct RoomReadResult final
{
    RoomReadStatus status{RoomReadStatus::not_found};
    // The canonical-JSON response body. Non-empty only when `status` is `ok`.
    std::string body{};
};

// Wire names for the worker -> main relay of `/event` (WorkerEventLoop.cpp,
// WorkerPool.cpp). An unrecognised or missing name reads as `not_found`, so a
// frame that lost its status can never be mistaken for a served response.
[[nodiscard]] constexpr auto room_read_status_name(RoomReadStatus status) noexcept -> std::string_view
{
    switch (status)
    {
    case RoomReadStatus::ok:
        return "ok";
    case RoomReadStatus::forbidden:
        return "forbidden";
    case RoomReadStatus::malformed:
        return "malformed";
    case RoomReadStatus::too_large:
        return "too_large";
    case RoomReadStatus::busy:
        return "busy";
    case RoomReadStatus::not_found:
        break;
    }
    return "not_found";
}

[[nodiscard]] constexpr auto room_read_status_from_name(std::string_view name) noexcept -> RoomReadStatus
{
    if (name == "ok")
    {
        return RoomReadStatus::ok;
    }
    if (name == "forbidden")
    {
        return RoomReadStatus::forbidden;
    }
    if (name == "malformed")
    {
        return RoomReadStatus::malformed;
    }
    if (name == "too_large")
    {
        return RoomReadStatus::too_large;
    }
    if (name == "busy")
    {
        return RoomReadStatus::busy;
    }
    return RoomReadStatus::not_found;
}

} // namespace merovingian::federation
