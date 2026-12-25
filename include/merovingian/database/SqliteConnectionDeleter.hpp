// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/SqliteWriterWatch.hpp"

#include <memory>

struct sqlite3;

namespace merovingian::database
{

struct SqliteConnectionDeleter final
{
    auto operator()(sqlite3* connection) const noexcept -> void;

    // What reports this connection's commits; unset for a read-only one. It lives as long as the connection, because
    // SQLite's hooks point to it.
    std::unique_ptr<detail::SqliteWriterWatch> writer_watch{};
};

using SqliteConnection = std::unique_ptr<sqlite3, SqliteConnectionDeleter>;

} // namespace merovingian::database
