// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/PersistentClientTxnRecord.hpp"
#include "merovingian/database/PersistentDeviceListChange.hpp"
#include "merovingian/database/PersistentPresence.hpp"
#include "merovingian/database/PersistentReceipt.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/PersistentToDeviceMessage.hpp"

#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace merovingian::tests
{

// A store function that takes sync positions for several rows of one transaction, called with `poison` in the text of
// the last row, so that a database which cannot hold the text refuses the transaction after the positions are taken.
struct RefusedSyncBatch final
{
    std::string name{};
    std::function<bool(database::PersistentStore&, std::string const& poison)> write{};
};

// Every such function of the store (ADR-0901). A new one belongs in this list.
[[nodiscard]] inline auto refused_sync_batches() -> std::vector<RefusedSyncBatch>
{
    auto const messages = [](std::string const& poison) {
        return std::vector<database::PersistentToDeviceMessage>{
            {0U, "@peer:remote.example.org", "@alice:example.org", "A", "m.test",          "{}"},
            {0U, "@peer:remote.example.org", "@alice:example.org", "B", "m.test",          "{}"},
            {0U, "@peer:remote.example.org", "@alice:example.org", "C", "m.test" + poison, "{}"}
        };
    };
    auto const receipts = [](std::string const& poison) {
        auto first = database::PersistentReceipt{};
        first.room_id = "!room:example.org";
        first.receipt_type = "m.read";
        first.user_id = "@peer:remote.example.org";
        first.event_id = "$event";
        auto second = first;
        second.thread_id = "$thread" + poison;
        return std::vector<database::PersistentReceipt>{std::move(first), std::move(second)};
    };
    auto batches = std::vector<RefusedSyncBatch>{};
    batches.emplace_back("enqueue_to_device_messages", [messages](auto& store, std::string const& poison) {
        return database::enqueue_to_device_messages(store, messages(poison));
    });
    batches.emplace_back(
        "enqueue_to_device_messages_with_client_txn", [messages](auto& store, std::string const& poison) {
            auto record = database::PersistentClientTxnRecord{};
            record.user_id = "@alice:example.org";
            record.device_id = "A";
            record.event_type = "m.test";
            record.txn_id = "t1";
            return database::enqueue_to_device_messages_with_client_txn(store, messages(poison), std::move(record));
        });
    batches.emplace_back("record_device_list_changes", [](auto& store, std::string const& poison) {
        auto changes = std::vector<database::PersistentDeviceListChange>{};
        changes.push_back({0U, "@alice:example.org", "@peer:remote.example.org", "changed"});
        changes.push_back({0U, "@alice:example.org", "@peer" + poison + "2:remote.example.org", "changed"});
        return database::record_device_list_changes(store, std::move(changes));
    });
    batches.emplace_back("store_receipts", [receipts](auto& store, std::string const& poison) {
        return database::store_receipts(store, receipts(poison), 0U);
    });
    batches.emplace_back("store_receipt", [receipts](auto& store, std::string const& poison) {
        return database::store_receipt(store, receipts(poison).back());
    });
    batches.emplace_back("upsert_presence_states", [](auto& store, std::string const& poison) {
        auto first = database::PersistentPresence{};
        first.user_id = "@peer:remote.example.org";
        first.presence = "online";
        auto second = first;
        second.user_id = "@peer2:remote.example.org";
        second.status_msg = "away" + poison;
        auto states = std::vector<database::PersistentPresence>{std::move(first), std::move(second)};
        return database::upsert_presence_states(store, std::move(states));
    });
    return batches;
}

} // namespace merovingian::tests
