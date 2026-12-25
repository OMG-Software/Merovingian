// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

struct sqlite3;

namespace merovingian::database::detail
{

// A deferred read transaction. Its first read takes SHARED and holds it to
// the end, so every statement in between reads one committed state of the
// database, and a writer's commit waits for it (ADR-0161). Ending it
// releases the lock; a read has nothing to commit.
class SqliteReadTransaction final
{
public:
    explicit SqliteReadTransaction(sqlite3& connection);
    SqliteReadTransaction(SqliteReadTransaction const& other) = delete;
    auto operator=(SqliteReadTransaction const& other) -> SqliteReadTransaction& = delete;
    SqliteReadTransaction(SqliteReadTransaction&& other) noexcept = delete;
    auto operator=(SqliteReadTransaction&& other) noexcept -> SqliteReadTransaction& = delete;
    ~SqliteReadTransaction();

    [[nodiscard]] auto active() const noexcept -> bool;

private:
    sqlite3& connection_;
    bool active_{false};
};

} // namespace merovingian::database::detail
