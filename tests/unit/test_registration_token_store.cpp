// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// The registration-token store functions (migration 007, ADR-0886): what each refuses, that a write is one transaction
// with bound parameters only and the hash bound as sensitive, that a new token drops the dead ones in the same
// transaction, the cap, that memory changes only after a commit, and a round trip through a SQLite file with strict
// hydration that the federation worker's profile skips.
#include "../support/TempDirectory.hpp"
#include "merovingian/auth/Token.hpp"
#include "merovingian/database/BoundValue.hpp"
#include "merovingian/database/PersistentRegistrationToken.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/PersistentStoreOpenResult.hpp"
#include "merovingian/database/PreparedStatement.hpp"
#include "merovingian/database/RegistrationTokenRowText.hpp"
#include "merovingian/database/RegistrationTokenStore.hpp"
#include "merovingian/database/RegistrationTokenStoreOutcome.hpp"
#include "merovingian/database/RegistrationTokenTable.hpp"
#include "merovingian/database/TableLoadProfile.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <sqlite3.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>

namespace
{

namespace db = merovingian::database;
using db::PersistentRegistrationToken;
using db::RegistrationTokenStoreOutcome;

[[nodiscard]] auto hash_of(std::size_t number) -> std::string
{
    auto digits = std::array<char, 17U>{};
    std::ignore = std::snprintf(digits.data(), digits.size(), "%016zx", number);
    return std::string{merovingian::auth::registration_token_hash_prefix} + std::string(48U, 'a') + digits.data();
}

[[nodiscard]] auto id_of(std::size_t number) -> std::string
{
    auto digits = std::array<char, 17U>{};
    std::ignore = std::snprintf(digits.data(), digits.size(), "%016zx", number);
    return std::string{digits.data()};
}

[[nodiscard]] auto token_row(std::size_t number, std::uint64_t expires_ms = 10'000U, std::uint64_t uses_allowed = 0U,
                             std::uint64_t uses_completed = 0U) -> PersistentRegistrationToken
{
    return {id_of(number), hash_of(number), "@admin:example.org", 1'000U, expires_ms, uses_allowed, uses_completed};
}

[[nodiscard]] auto opened_store() -> db::PersistentStoreOpenResult
{
    auto opened = db::open_persistent_store();
    REQUIRE(opened.ok);
    return opened;
}

struct SqliteClose final
{
    auto operator()(sqlite3* connection) const noexcept -> void
    {
        sqlite3_close(connection);
    }
};

// Runs one query on its own connection to the file and returns the text of its first column of its first row.
[[nodiscard]] auto sqlite_first_text(std::filesystem::path const& path, char const* sql) -> std::string
{
    auto* raw = static_cast<sqlite3*>(nullptr);
    auto const opened = sqlite3_open_v2(path.string().c_str(), &raw, SQLITE_OPEN_READONLY, nullptr);
    auto const connection = std::unique_ptr<sqlite3, SqliteClose>{raw};
    auto text = std::string{};
    if (opened != SQLITE_OK)
    {
        return text;
    }
    auto* statement = static_cast<sqlite3_stmt*>(nullptr);
    if (sqlite3_prepare_v2(connection.get(), sql, -1, &statement, nullptr) == SQLITE_OK &&
        sqlite3_step(statement) == SQLITE_ROW)
    {
        auto const* value = sqlite3_column_text(statement, 0);
        if (value != nullptr)
        {
            // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
            text = reinterpret_cast<char const*>(value);
        }
    }
    sqlite3_finalize(statement);
    return text;
}

using RawRow = std::array<std::string, db::registration_token_row_columns>;

// The seven columns of a valid row allowing one use, as the text the store writes, for a test to change one of.
[[nodiscard]] auto raw_row(std::size_t number) -> RawRow
{
    return {id_of(number), hash_of(number), "@admin:example.org", "1000", "10000", "1", "0"};
}

// Writes `values` to the store's database as one row of `registration_tokens`, without touching memory, the way a
// damaged or foreign file would hold it.
[[nodiscard]] auto insert_raw_row(db::PersistentStore& store, RawRow const& values) -> bool
{
    auto statement = db::PreparedStatement{
        "insert_raw_registration_token",
        "INSERT INTO registration_tokens (token_id, token_hash, created_by, created_ms, expires_ms, uses_allowed, "
        "uses_completed) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        {}};
    for (auto const& value : values)
    {
        statement.parameters.push_back(db::BoundValue{value, false});
    }
    return db::commit_persistent_transaction(store, {statement});
}

[[nodiscard]] auto temporary_database(std::string_view stem) -> std::filesystem::path
{
    return merovingian::tests::temporary_directory() /
           (std::string{stem} + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) +
            ".sqlite3");
}

struct RawRowCase final
{
    std::string_view name{};
    std::size_t column{0U};
    std::string_view value{};
};

} // namespace

SCENARIO("A registration token is stored, and a row outside its rules or already held is refused",
         "[database][registration-tokens][token-store]")
{
    GIVEN("an in-memory store holding one token")
    {
        auto opened = opened_store();
        auto& store = opened.store;
        REQUIRE(db::store_registration_token(store, token_row(1U), 2'000U) == RegistrationTokenStoreOutcome::stored);

        WHEN("a second valid token is stored")
        {
            auto const outcome = db::store_registration_token(store, token_row(2U, 9'000U, 3U), 2'000U);

            THEN("memory holds it with every field, under both lookups")
            {
                REQUIRE(outcome == RegistrationTokenStoreOutcome::stored);
                REQUIRE(store.registration_tokens.size() == 2U);
                auto const* row = store.registration_tokens.find(id_of(2U));
                REQUIRE(row != nullptr);
                REQUIRE(row->token_hash == hash_of(2U));
                REQUIRE(row->created_by == "@admin:example.org");
                REQUIRE(row->created_ms == 1'000U);
                REQUIRE(row->expires_ms == 9'000U);
                REQUIRE(row->uses_allowed == 3U);
                REQUIRE(row->uses_completed == 0U);
                REQUIRE(store.registration_tokens.find_by_hash(hash_of(2U)) == row);
            }
        }

        WHEN("a row that is not storable, or that repeats a held token ID or hash, is stored")
        {
            auto const broken =
                GENERATE(std::pair<std::string_view, PersistentRegistrationToken>{"the held token ID",
                                                                                  [] {
                                                                                      auto row = token_row(2U);
                                                                                      row.token_id = id_of(1U);
                                                                                      return row;
                                                                                  }()},
                         std::pair<std::string_view, PersistentRegistrationToken>{"the held hash",
                                                                                  [] {
                                                                                      auto row = token_row(2U);
                                                                                      row.token_hash = hash_of(1U);
                                                                                      return row;
                                                                                  }()},
                         std::pair<std::string_view, PersistentRegistrationToken>{"an expiry at the creation time",
                                                                                  token_row(2U, 1'000U)},
                         std::pair<std::string_view, PersistentRegistrationToken>{"a token ID that is not hex", [] {
                                                                                      auto row = token_row(2U);
                                                                                      row.token_id = "token-two";
                                                                                      return row;
                                                                                  }()});
            INFO(broken.first);
            db::enable_statement_capture(store, 16U);
            auto const before = db::committed_transaction_count(store);
            auto const outcome = db::store_registration_token(store, broken.second, 2'000U);

            THEN("it is refused, nothing is written and memory is unchanged")
            {
                REQUIRE(outcome == RegistrationTokenStoreOutcome::refused);
                REQUIRE(db::committed_transaction_count(store) == before);
                REQUIRE(store.captured_statements.empty());
                REQUIRE(store.registration_tokens.size() == 1U);
            }
        }

        WHEN("the commit of a new token fails")
        {
            db::force_next_persist_failures(store, 1U);
            auto const outcome = db::store_registration_token(store, token_row(2U), 2'000U);

            THEN("it reports the failure and memory is exactly as it was")
            {
                REQUIRE(outcome == RegistrationTokenStoreOutcome::failed);
                REQUIRE(store.registration_tokens.size() == 1U);
                REQUIRE(store.registration_tokens.find(id_of(2U)) == nullptr);
            }
        }
    }
}

SCENARIO("A new registration token drops the expired ones in the same transaction, and keeps a used-up one",
         "[database][registration-tokens][token-store]")
{
    GIVEN("a store holding a live token, an expired token and a used-up token")
    {
        auto opened = opened_store();
        auto& store = opened.store;
        REQUIRE(db::store_registration_token(store, token_row(1U, 10'000U), 2'000U) ==
                RegistrationTokenStoreOutcome::stored);
        REQUIRE(db::store_registration_token(store, token_row(2U, 3'000U), 2'000U) ==
                RegistrationTokenStoreOutcome::stored);
        REQUIRE(db::store_registration_token(store, token_row(3U, 10'000U, 1U), 2'000U) ==
                RegistrationTokenStoreOutcome::stored);
        REQUIRE(db::set_registration_token_uses(store, id_of(3U), 1U));

        WHEN("a new token is stored at 5000 ms")
        {
            db::enable_statement_capture(store, 16U);
            auto const before = db::committed_transaction_count(store);
            auto const outcome = db::store_registration_token(store, token_row(4U), 5'000U);

            THEN("one transaction deletes the expired row and inserts the new one, the used-up row stays until it "
                 "expires, and memory agrees")
            {
                REQUIRE(outcome == RegistrationTokenStoreOutcome::stored);
                REQUIRE(db::committed_transaction_count(store) == before + 1U);
                auto const& captured = store.captured_statements;
                REQUIRE(captured.size() == 2U);
                REQUIRE(captured[0].name == "delete_registration_token");
                REQUIRE(captured[0].parameters[0].value == id_of(2U));
                REQUIRE(captured[1].name == "insert_registration_token");
                REQUIRE(store.registration_tokens.size() == 3U);
                REQUIRE(store.registration_tokens.find(id_of(1U)) != nullptr);
                REQUIRE(store.registration_tokens.find(id_of(2U)) == nullptr);
                REQUIRE(store.registration_tokens.find(id_of(3U)) != nullptr);
                REQUIRE(store.registration_tokens.find(id_of(4U)) != nullptr);
            }
        }
    }
}

SCENARIO("The registration token store refuses a token past its cap of live tokens",
         "[database][registration-tokens][token-store]")
{
    GIVEN("a store holding the cap of live tokens, one of which expires at 3000 ms")
    {
        auto opened = opened_store();
        auto& store = opened.store;
        REQUIRE(db::store_registration_token(store, token_row(0U, 3'000U), 2'000U) ==
                RegistrationTokenStoreOutcome::stored);
        for (auto number = std::size_t{1U}; number < db::max_registration_tokens; ++number)
        {
            REQUIRE(db::store_registration_token(store, token_row(number), 2'000U) ==
                    RegistrationTokenStoreOutcome::stored);
        }
        REQUIRE(store.registration_tokens.size() == db::max_registration_tokens);
        auto const extra = db::max_registration_tokens;

        WHEN("one more token is stored while every token is still live")
        {
            auto const before = db::committed_transaction_count(store);
            auto const outcome = db::store_registration_token(store, token_row(extra), 2'500U);

            THEN("it is refused as full, nothing is written and no live token is evicted")
            {
                REQUIRE(outcome == RegistrationTokenStoreOutcome::full);
                REQUIRE(db::committed_transaction_count(store) == before);
                REQUIRE(store.registration_tokens.size() == db::max_registration_tokens);
                REQUIRE(store.registration_tokens.find(id_of(extra)) == nullptr);
                REQUIRE(store.registration_tokens.find(id_of(0U)) != nullptr);
            }
        }

        WHEN("one more token is stored after the first token has expired")
        {
            auto const outcome = db::store_registration_token(store, token_row(extra), 5'000U);

            THEN("it is stored and the expired row is gone, so the cap still holds")
            {
                REQUIRE(outcome == RegistrationTokenStoreOutcome::stored);
                REQUIRE(store.registration_tokens.size() == db::max_registration_tokens);
                REQUIRE(store.registration_tokens.find(id_of(0U)) == nullptr);
                REQUIRE(store.registration_tokens.find(id_of(extra)) != nullptr);
            }
        }

        WHEN("one live token is revoked, a one-use token takes its place and is used, and one more is stored")
        {
            REQUIRE(db::delete_registration_token(store, id_of(1U)));
            REQUIRE(db::store_registration_token(store, token_row(extra, 10'000U, 1U), 2'500U) ==
                    RegistrationTokenStoreOutcome::stored);
            REQUIRE(db::set_registration_token_uses(store, id_of(extra), 1U));
            auto const outcome = db::store_registration_token(store, token_row(extra + 1U), 2'600U);

            THEN("it is refused as full: a used-up token counts against the cap until it expires, so the table stays "
                 "bounded")
            {
                REQUIRE(outcome == RegistrationTokenStoreOutcome::full);
                REQUIRE(store.registration_tokens.size() == db::max_registration_tokens);
                REQUIRE(store.registration_tokens.find(id_of(extra)) != nullptr);
                REQUIRE(store.registration_tokens.find(id_of(extra + 1U)) == nullptr);
            }
        }

        WHEN("one live token is revoked and then one more is stored while the others are live")
        {
            REQUIRE(db::delete_registration_token(store, id_of(1U)));
            auto const outcome = db::store_registration_token(store, token_row(extra), 2'500U);

            THEN("it is stored")
            {
                REQUIRE(outcome == RegistrationTokenStoreOutcome::stored);
                REQUIRE(store.registration_tokens.size() == db::max_registration_tokens);
                REQUIRE(store.registration_tokens.find(id_of(1U)) == nullptr);
                REQUIRE(store.registration_tokens.find(id_of(extra)) != nullptr);
            }
        }
    }
}

SCENARIO("A registration token is written with bound parameters only and its hash bound as sensitive",
         "[database][registration-tokens][token-store][security]")
{
    GIVEN("a memory store capturing statements")
    {
        auto opened = opened_store();
        auto& store = opened.store;
        db::enable_statement_capture(store, 16U);

        WHEN("a token is stored, has a use counted and is deleted")
        {
            REQUIRE(db::store_registration_token(store, token_row(7U, 10'000U, 5U), 2'000U) ==
                    RegistrationTokenStoreOutcome::stored);
            REQUIRE(db::set_registration_token_uses(store, id_of(7U), 1U));
            REQUIRE(db::delete_registration_token(store, id_of(7U)));
            auto const& captured = store.captured_statements;

            THEN("every statement uses $n placeholders and none carries a value in its SQL")
            {
                REQUIRE(captured.size() == 3U);
                for (auto const& statement : captured)
                {
                    INFO("statement " << statement.name);
                    REQUIRE(statement.sql.find('$') != std::string::npos);
                    REQUIRE(statement.sql.find(id_of(7U)) == std::string::npos);
                    REQUIRE(statement.sql.find(hash_of(7U)) == std::string::npos);
                }
                REQUIRE(captured[0].name == "insert_registration_token");
                REQUIRE(captured[0].parameters.size() == 7U);
                REQUIRE(captured[0].parameters[1].value == hash_of(7U));
                REQUIRE(captured[0].parameters[1].sensitive);
                REQUIRE_FALSE(captured[0].parameters[0].sensitive);
                REQUIRE(captured[0].parameters[4].value == "10000");
                REQUIRE(captured[0].parameters[5].value == "5");
                REQUIRE(captured[1].sql == "UPDATE registration_tokens SET uses_completed = $1 WHERE token_id = $2");
                REQUIRE(captured[1].parameters[0].value == "1");
                REQUIRE(captured[2].sql == "DELETE FROM registration_tokens WHERE token_id = $1");
            }
        }
    }
}

SCENARIO("A registration token's uses are counted only within its limit, and a failed commit changes nothing",
         "[database][registration-tokens][token-store]")
{
    GIVEN("a store holding a token allowing two uses")
    {
        auto opened = opened_store();
        auto& store = opened.store;
        REQUIRE(db::store_registration_token(store, token_row(1U, 10'000U, 2U), 2'000U) ==
                RegistrationTokenStoreOutcome::stored);

        WHEN("uses are counted up to the limit and one past it")
        {
            auto const first = db::set_registration_token_uses(store, id_of(1U), 1U);
            auto const second = db::set_registration_token_uses(store, id_of(1U), 2U);
            auto const third = db::set_registration_token_uses(store, id_of(1U), 3U);

            THEN("the two within the limit are kept and the third is refused")
            {
                REQUIRE(first);
                REQUIRE(second);
                REQUIRE_FALSE(third);
                REQUIRE(store.registration_tokens.find(id_of(1U))->uses_completed == 2U);
            }
        }

        WHEN("a use is counted for a token that is not held")
        {
            auto const before = db::committed_transaction_count(store);

            THEN("it is refused without a write")
            {
                REQUIRE_FALSE(db::set_registration_token_uses(store, id_of(9U), 1U));
                REQUIRE(db::committed_transaction_count(store) == before);
            }
        }

        WHEN("the commit of a counted use fails")
        {
            db::force_next_persist_failures(store, 1U);
            auto const counted = db::set_registration_token_uses(store, id_of(1U), 1U);

            THEN("it reports the failure and the count in memory is unchanged")
            {
                REQUIRE_FALSE(counted);
                REQUIRE(store.registration_tokens.find(id_of(1U))->uses_completed == 0U);
            }
        }

        WHEN("the commit of a delete fails, and then a delete of an absent token runs")
        {
            db::force_next_persist_failures(store, 1U);
            auto const failed = db::delete_registration_token(store, id_of(1U));
            auto const absent = db::delete_registration_token(store, id_of(9U));

            THEN("the failed delete leaves the token in memory, and the absent delete succeeds")
            {
                REQUIRE_FALSE(failed);
                REQUIRE(store.registration_tokens.find(id_of(1U)) != nullptr);
                REQUIRE(absent);
            }
        }
    }
}

SCENARIO("Registration tokens survive a reopen of a SQLite store with every column",
         "[database][registration-tokens][token-store][sqlite]")
{
    GIVEN("a SQLite store holding two tokens, one with a use counted, and a third deleted")
    {
        auto const path = temporary_database("merovingian-registration-tokens-");
        {
            auto opened = db::open_sqlite_persistent_store(path.string());
            REQUIRE(opened.ok);
            REQUIRE(db::store_registration_token(opened.store, token_row(1U, 172'801'000U), 2'000U) ==
                    RegistrationTokenStoreOutcome::stored);
            REQUIRE(db::store_registration_token(opened.store, token_row(2U, 10'000U, 4U), 2'000U) ==
                    RegistrationTokenStoreOutcome::stored);
            REQUIRE(db::set_registration_token_uses(opened.store, id_of(2U), 3U));
            REQUIRE(db::store_registration_token(opened.store, token_row(3U), 2'000U) ==
                    RegistrationTokenStoreOutcome::stored);
            REQUIRE(db::delete_registration_token(opened.store, id_of(3U)));
        }

        WHEN("the store is opened again")
        {
            auto reopened = db::open_sqlite_persistent_store(path.string());
            REQUIRE(reopened.ok);
            auto const& table = reopened.store.registration_tokens;

            THEN("exactly the surviving rows are back with every column, and both lookups answer")
            {
                REQUIRE(table.size() == 2U);
                auto const* first = table.find(id_of(1U));
                REQUIRE(first != nullptr);
                REQUIRE(first->token_hash == hash_of(1U));
                REQUIRE(first->created_by == "@admin:example.org");
                REQUIRE(first->created_ms == 1'000U);
                REQUIRE(first->expires_ms == 172'801'000U);
                REQUIRE(first->uses_allowed == 0U);
                auto const* second = table.find(id_of(2U));
                REQUIRE(second != nullptr);
                REQUIRE(second->uses_allowed == 4U);
                REQUIRE(second->uses_completed == 3U);
                REQUIRE(table.find_by_hash(hash_of(2U)) == second);
                REQUIRE(table.find(id_of(3U)) == nullptr);
                REQUIRE(reopened.store.registration_token_rows_skipped_at_load == 0U);
                REQUIRE(sqlite_first_text(path, "SELECT count(*) FROM registration_tokens") == "2");
            }
        }
        std::filesystem::remove(path);
    }
}

SCENARIO("Hydration reads a registration token row strictly and counts the rows it skips",
         "[database][registration-tokens][token-store][sqlite]")
{
    GIVEN("a SQLite file holding a valid row and one row that is not read exactly")
    {
        auto const bad =
            GENERATE(RawRowCase{"a created_ms that is not a number", 3U, "abc"},
                     RawRowCase{"an empty expires_ms", 4U, ""}, RawRowCase{"a negative uses_allowed", 5U, "-1"},
                     RawRowCase{"a uses_completed of 21 digits", 6U, "123456789012345678901"},
                     RawRowCase{"an expiry before the creation time", 4U, "500"},
                     // Created at 1000 ms, so this expiry is 48 hours and one millisecond later (CASA 1.1.2).
                     RawRowCase{"a lifetime past 48 hours", 4U, "172801001"},
                     RawRowCase{"more uses completed than allowed", 6U, "2"},
                     RawRowCase{"a hash without the prefix", 1U, "0123456789abcdef"},
                     RawRowCase{"an empty creator", 2U, ""}, RawRowCase{"a token ID that is not hex", 0U, "zz"});
        INFO(bad.name);
        auto const path = temporary_database("merovingian-registration-tokens-strict-");
        {
            auto opened = db::open_sqlite_persistent_store(path.string());
            REQUIRE(opened.ok);
            REQUIRE(db::store_registration_token(opened.store, token_row(1U), 2'000U) ==
                    RegistrationTokenStoreOutcome::stored);
            auto damaged = raw_row(2U);
            damaged[bad.column] = std::string{bad.value};
            REQUIRE(insert_raw_row(opened.store, damaged));
        }

        WHEN("the store is opened")
        {
            auto reopened = db::open_sqlite_persistent_store(path.string());

            THEN("the row is not loaded, stays in the file and is counted, and the valid row loads")
            {
                REQUIRE(reopened.ok);
                REQUIRE(reopened.store.registration_tokens.size() == 1U);
                REQUIRE(reopened.store.registration_tokens.find(id_of(1U)) != nullptr);
                REQUIRE(reopened.store.registration_token_rows_skipped_at_load == 1U);
                REQUIRE(sqlite_first_text(path, "SELECT count(*) FROM registration_tokens") == "2");
            }
        }
        std::filesystem::remove(path);
    }
}

SCENARIO("Hydration skips a registration token row that repeats a held hash and counts it",
         "[database][registration-tokens][token-store][sqlite]")
{
    GIVEN("a SQLite file holding a row and a second row with the same hash")
    {
        auto const path = temporary_database("merovingian-registration-tokens-dup-");
        {
            auto opened = db::open_sqlite_persistent_store(path.string());
            REQUIRE(opened.ok);
            REQUIRE(db::store_registration_token(opened.store, token_row(1U), 2'000U) ==
                    RegistrationTokenStoreOutcome::stored);
            auto same_hash = raw_row(2U);
            same_hash[1] = hash_of(1U);
            REQUIRE(insert_raw_row(opened.store, same_hash));
        }

        WHEN("the store is opened")
        {
            auto reopened = db::open_sqlite_persistent_store(path.string());

            THEN("the first row keeps the hash and the second is skipped, counted and left in the file")
            {
                REQUIRE(reopened.ok);
                REQUIRE(reopened.store.registration_tokens.size() == 1U);
                REQUIRE(reopened.store.registration_tokens.find(id_of(1U)) != nullptr);
                REQUIRE(reopened.store.registration_tokens.find(id_of(2U)) == nullptr);
                REQUIRE(reopened.store.registration_token_rows_skipped_at_load == 1U);
                REQUIRE(sqlite_first_text(path, "SELECT count(*) FROM registration_tokens") == "2");
            }
        }
        std::filesystem::remove(path);
    }
}

SCENARIO("A store opened with the federation worker profile does not load registration tokens",
         "[database][registration-tokens][token-store][sqlite]")
{
    GIVEN("a SQLite store holding two tokens")
    {
        auto const path = temporary_database("merovingian-registration-tokens-profile-");
        {
            auto opened = db::open_sqlite_persistent_store(path.string());
            REQUIRE(opened.ok);
            REQUIRE(db::store_registration_token(opened.store, token_row(1U), 2'000U) ==
                    RegistrationTokenStoreOutcome::stored);
            REQUIRE(db::store_registration_token(opened.store, token_row(2U), 2'000U) ==
                    RegistrationTokenStoreOutcome::stored);
        }

        WHEN("it is opened with the full profile and with the federation worker profile")
        {
            auto const full = db::open_sqlite_persistent_store(path.string(), db::TableLoadProfile::full);
            auto const worker =
                db::open_sqlite_persistent_store(path.string(), db::TableLoadProfile::federation_worker);

            THEN("the full profile loads both, the worker profile loads none and counts no skipped row")
            {
                REQUIRE(full.ok);
                REQUIRE(full.store.registration_tokens.size() == 2U);
                REQUIRE(worker.ok);
                REQUIRE(worker.store.registration_tokens.size() == 0U);
                REQUIRE(worker.store.registration_token_rows_skipped_at_load == 0U);
            }
        }
        std::filesystem::remove(path);
    }
}
