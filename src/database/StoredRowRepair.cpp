// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/database/StoredRowRepair.hpp"

#include "merovingian/database/BoundValue.hpp"

#include <cstddef>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace merovingian::database
{
namespace
{

    // The spec's bound for user, room and event IDs, event types and opaque IDs (appendices, "Identifier Grammar"), and
    // more than its longest server name (230 characters).
    constexpr auto max_identifier_bytes = std::size_t{255U};

    // How long a federation row is kept once nothing uses it: the dispatch worker's limit for a failing destination's
    // transactions (`DispatchWorkerConfig::max_failing_transaction_age_ms`).
    constexpr auto max_idle_federation_row_age_ms = std::uint64_t{24U} * 60U * 60U * 1000U;

    // Builds the rules for one backend. SQL text comes from the literals in this file only; every value is bound.
    class RepairRules final
    {
    public:
        explicit RepairRules(PersistentStoreBackend backend) noexcept
            : postgresql_{backend == PersistentStoreBackend::postgresql}
        {
        }

        auto add(std::string const& name, std::string_view table, std::string_view condition,
                 std::vector<BoundValue> const& parameters) -> void
        {
            auto const rows = " FROM " + std::string{table} + " WHERE " + std::string{condition};
            rules_.push_back({
                {name + "_count", "SELECT count(*)" + rows, parameters},
                {name,            "DELETE" + rows,          parameters}
            });
        }

        // `length` counts characters, so SQLite measures the bytes of the value as a blob. The bound limit is text on
        // both backends, and SQLite orders every number before every text: without the cast nothing would match.
        [[nodiscard]] auto longer_than(std::string_view column, std::string_view limit) const -> std::string
        {
            auto const name = std::string{column};
            return (postgresql_ ? "octet_length(" + name + ")" : "length(CAST(" + name + " AS BLOB))") + " > CAST(" +
                   std::string{limit} + " AS INTEGER)";
        }

        [[nodiscard]] auto take() -> std::vector<StoredRowRepair>
        {
            return std::move(rules_);
        }

    private:
        bool postgresql_{false};
        std::vector<StoredRowRepair> rules_{};
    };

    // True for a decimal text column at or below the bound cutoff, named by its two parameters. The columns are TEXT,
    // so a shorter number is smaller and numbers of one length compare as text. A value that is not digits is never
    // matched, so a row this server cannot read is not judged by its age.
    [[nodiscard]] auto at_or_before(std::string_view column, std::string_view cutoff_length, std::string_view cutoff)
        -> std::string
    {
        auto const name = std::string{column};
        auto const digits = "length(CAST(" + std::string{cutoff_length} + " AS TEXT))";
        return name + " <> '' AND rtrim(" + name + ", '0123456789') = '' AND (length(" + name + ") < " + digits +
               " OR (length(" + name + ") = " + digits + " AND " + name + " <= CAST(" + std::string{cutoff} +
               " AS TEXT)))";
    }

} // namespace

auto stored_row_repairs(PersistentStoreBackend backend, std::uint64_t now_ms) -> std::vector<StoredRowRepair>
{
    auto const limit = BoundValue{std::to_string(max_identifier_bytes), false};
    auto const cutoff = BoundValue{
        std::to_string(now_ms > max_idle_federation_row_age_ms ? now_ms - max_idle_federation_row_age_ms : 0U), false};
    auto repair = RepairRules{backend};

    // Queued deliveries and delivery records for a name no server can have. A real name's queue is left to the dispatch
    // worker: it ages out what a failing destination holds.
    repair.add("repair_federation_transactions_long_name", "federation_transactions",
               repair.longer_than("server_name", "$1"), {limit});
    repair.add("repair_federation_destinations_long_name", "federation_destinations",
               repair.longer_than("server_name", "$1"), {limit});
    // A record of a server that never answered (its time is 0) is of use while a delivery waits for it, or while its
    // backoff runs. One of a server that did answer is kept whatever its age: the dispatch worker counts that server as
    // proven, and bounds the number of such records itself.
    // The queue has no index by server name: PostgreSQL joins NOT EXISTS by a hash of any size, and SQLite indexes the
    // list of an IN once.
    auto const nothing_queued =
        std::string{backend == PersistentStoreBackend::postgresql
                        ? "NOT EXISTS (SELECT 1 FROM federation_transactions AS queued WHERE queued.server_name = "
                          "federation_destinations.server_name)"
                        : "server_name NOT IN (SELECT server_name FROM federation_transactions)"};
    repair.add("repair_federation_destinations_idle", "federation_destinations",
               at_or_before("retry_after_ts", "$1", "$2") + " AND last_success_ts IN ('0', '') AND " + nothing_queued,
               {cutoff, cutoff});

    // Client-chosen IDs that were stored before their length was checked.
    repair.add("repair_key_signatures_long_id", "key_signatures",
               repair.longer_than("target_user_id", "$1") + " OR " + repair.longer_than("target_device_id", "$2"),
               {limit, limit});
    repair.add("repair_key_backup_sessions_long_id", "key_backup_sessions",
               repair.longer_than("room_id", "$1") + " OR " + repair.longer_than("session_id", "$2"), {limit, limit});
    repair.add("repair_account_data_long_type", "account_data", repair.longer_than("event_type", "$1"), {limit});
    repair.add("repair_room_account_data_long_type", "room_account_data", repair.longer_than("event_type", "$1"),
               {limit});

    if (backend == PersistentStoreBackend::sqlite)
    {
        // One such value makes the whole /sync answer it is part of unserialisable.
        auto const is_not_utf8 = [](std::string_view column) {
            return std::string{sqlite_text_is_utf8_function} + "(" + std::string{column} + ") = 0";
        };
        repair.add("repair_to_device_messages_not_utf8", "to_device_messages", is_not_utf8("message_type"), {});
        repair.add("repair_account_data_not_utf8", "account_data", is_not_utf8("event_type"), {});
        repair.add("repair_room_account_data_not_utf8", "room_account_data", is_not_utf8("event_type"), {});
        repair.add("repair_client_txn_ids_not_utf8", "client_txn_ids", is_not_utf8("txn_id"), {});
    }
    return repair.take();
}

} // namespace merovingian::database
