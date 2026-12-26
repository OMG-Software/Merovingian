// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/database/SqliteExecution.hpp"

#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/database/SqliteStatementDeleter.hpp"

#include <sqlite3.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <variant>
#include <vector>

namespace merovingian::database::detail
{
namespace
{

    // SQLite looks for a hot journal whenever a connection takes its SHARED
    // lock: it checks that the journal exists, then that no process holds
    // RESERVED. A writer that deletes its journal and unlocks between those
    // two checks makes a live commit look like a crashed one (SQLite ticket
    // #3883). A read-write connection settles that under EXCLUSIVE; a read-only
    // one, which the federation worker uses for every room reload, fails at
    // once with SQLITE_READONLY_ROLLBACK and never reaches the busy handler.
    // Retry that one result for a bounded time (ADR-0159). A journal that is
    // really hot outlasts the budget, fails as before, and is rolled back by
    // main's next read-write connection.
    constexpr auto false_hot_journal_retry_budget = std::chrono::seconds{2};
    constexpr auto false_hot_journal_retry_pause = std::chrono::milliseconds{10};

    [[nodiscard]] auto is_false_hot_journal(sqlite3& connection, int result) -> bool
    {
        return result != SQLITE_OK && result != SQLITE_ROW && result != SQLITE_DONE &&
               sqlite3_extended_errcode(&connection) == SQLITE_READONLY_ROLLBACK;
    }

} // namespace

[[nodiscard]] auto retry_false_hot_journal(sqlite3& connection, std::function<int()> const& operation) -> int
{
    auto const deadline = std::chrono::steady_clock::now() + false_hot_journal_retry_budget;
    auto result = operation();
    while (is_false_hot_journal(connection, result) && std::chrono::steady_clock::now() < deadline)
    {
        std::this_thread::sleep_for(false_hot_journal_retry_pause);
        result = operation();
    }
    return result;
}

[[nodiscard]] auto execute_sql(sqlite3& connection, std::string const& sql) -> bool
{
    auto* error = static_cast<char*>(nullptr);
    auto const ok = sqlite3_exec(&connection, sql.c_str(), nullptr, nullptr, &error) == SQLITE_OK;
    sqlite3_free(error);
    return ok;
}

[[nodiscard]] auto prepare(sqlite3& connection, std::string const& sql) -> std::optional<SqliteStatement>
{
    auto* raw = static_cast<sqlite3_stmt*>(nullptr);
    // Preparing can read the schema, and so take a SHARED lock.
    if (retry_false_hot_journal(connection, [&connection, &sql, &raw] {
            return sqlite3_prepare_v2(&connection, sql.c_str(), -1, &raw, nullptr);
        }) != SQLITE_OK)
    {
        return std::nullopt;
    }
    return SqliteStatement{raw};
}

// The first step of a read takes its SHARED lock, so only it can see a
// journal that looks hot; no row has been delivered yet, so rerunning it
// is the same read.
[[nodiscard]] auto first_step(sqlite3& connection, sqlite3_stmt& statement) -> int
{
    return retry_false_hot_journal(connection, [&statement] {
        std::ignore = sqlite3_reset(&statement);
        return sqlite3_step(&statement);
    });
}

[[nodiscard]] auto bind_text_params(sqlite3_stmt& statement, std::vector<std::string> const& params) -> bool
{
    for (auto i = std::size_t{0U}; i < params.size(); ++i)
    {
        if (params[i].size() > static_cast<std::size_t>(std::numeric_limits<int>::max()))
        {
            return false;
        }
        if (sqlite3_bind_text(&statement, static_cast<int>(i + 1U), params[i].c_str(),
                              static_cast<int>(params[i].size()), sqlite_transient_destructor()) != SQLITE_OK)
        {
            return false;
        }
    }
    return true;
}

[[nodiscard]] auto column_text(sqlite3_stmt& statement, int column) -> std::string
{
    auto const* value = sqlite3_column_text(&statement, column);
    if (value == nullptr)
    {
        return {};
    }
    // Length-based construction (#448): media blob bytes (and other
    // binary payloads) may legitimately contain NUL, which a C-string
    // constructor would silently truncate on reload.
    auto const size = sqlite3_column_bytes(&statement, column);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    return std::string{reinterpret_cast<char const*>(value), static_cast<std::size_t>(size)};
}

[[nodiscard]] auto text_is_true(std::string_view value) noexcept -> bool
{
    return value == "true";
}

[[nodiscard]] auto parse_u64(std::string_view value) noexcept -> std::uint64_t
{
    auto result = std::uint64_t{0U};
    for (auto const character : value)
    {
        if (character < '0' || character > '9')
        {
            return 0U;
        }
        result = (result * 10U) + static_cast<std::uint64_t>(character - '0');
    }
    return result;
}

[[nodiscard]] auto parse_invite_state_events_json(std::string_view json) -> std::vector<std::string>
{
    auto const parsed = canonicaljson::parse_lossless(json);
    if (parsed.error != canonicaljson::ParseError::none)
    {
        return {};
    }
    auto const* events = std::get_if<canonicaljson::Array>(&parsed.value.storage());
    if (events == nullptr)
    {
        return {};
    }
    auto result = std::vector<std::string>{};
    result.reserve(events->size());
    for (auto const& event : *events)
    {
        auto serialized = canonicaljson::serialize_canonical(event);
        if (serialized.error != canonicaljson::CanonicalJsonError::none)
        {
            return {};
        }
        result.push_back(std::move(serialized.output));
    }
    return result;
}

auto sqlite_transient_destructor() noexcept -> void (*)(void*)
{
    // SQLite documents -1 as the special destructor value that copies the bound data immediately.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast,performance-no-int-to-ptr)
    return reinterpret_cast<sqlite3_destructor_type>(-1);
}

auto main_database_file(sqlite3& connection) -> sqlite3_file*
{
    auto* file = static_cast<sqlite3_file*>(nullptr);
    if (sqlite3_file_control(&connection, "main", SQLITE_FCNTL_FILE_POINTER, static_cast<void*>(&file)) != SQLITE_OK ||
        file == nullptr || file->pMethods == nullptr)
    {
        return nullptr;
    }
    return file;
}

auto main_database_journal(sqlite3& connection) -> sqlite3_file*
{
    auto* journal = static_cast<sqlite3_file*>(nullptr);
    return sqlite3_file_control(&connection, "main", SQLITE_FCNTL_JOURNAL_POINTER, static_cast<void*>(&journal)) ==
                   SQLITE_OK
               ? journal
               : nullptr;
}

auto read_file_change_counter(sqlite3_file& file) -> std::optional<std::uint32_t>
{
    constexpr auto header_offset = sqlite3_int64{24};
    auto bytes = std::array<unsigned char, 4>{};
    if (file.pMethods->xRead(&file, bytes.data(), static_cast<int>(bytes.size()), header_offset) != SQLITE_OK)
    {
        return std::nullopt;
    }
    auto counter = std::uint32_t{0U};
    for (auto const byte : bytes)
    {
        counter = (counter << 8U) | byte;
    }
    return counter;
}

} // namespace merovingian::database::detail
