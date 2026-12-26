// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <chrono>
#include <functional>

struct sqlite3;

namespace merovingian::database::detail
{

// Runs `operation`, which takes a SHARED lock and returns an SQLite result code, until it does not fail because
// another connection holds the lock, or until `limit` is over. Returns the last result. The next write transaction of
// this process lets the waiting reader go first (ADR-0967): SQLite's own wait polls every 100 ms in the end, and
// commits that follow each other leave gaps far shorter than that. `operation` must be safe to run again.
[[nodiscard]] auto wait_for_shared_lock(sqlite3& connection, std::chrono::milliseconds limit,
                                        std::function<int()> const& operation) -> int;

} // namespace merovingian::database::detail
