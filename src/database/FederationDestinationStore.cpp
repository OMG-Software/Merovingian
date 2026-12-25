// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/database/FederationDestinationStore.hpp"

#include "merovingian/database/BoundValue.hpp"
#include "merovingian/database/PersistentFederationDestination.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/PreparedStatement.hpp"

#include <string_view>
#include <unordered_set>
#include <vector>

namespace merovingian::database
{

auto forget_federation_destinations(PersistentStore& store, std::span<std::string const> server_names) -> bool
{
    if (server_names.empty())
    {
        return true;
    }
    auto statements = std::vector<PreparedStatement>{};
    statements.reserve(server_names.size());
    for (auto const& server_name : server_names)
    {
        statements.push_back(PreparedStatement{"delete_federation_destination",
                                               "DELETE FROM federation_destinations WHERE server_name = $1",
                                               {BoundValue{server_name, false}}});
    }
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    auto const forgotten = std::unordered_set<std::string_view>{server_names.begin(), server_names.end()};
    std::erase_if(store.federation_destinations, [&forgotten](PersistentFederationDestination const& row) {
        return forgotten.contains(row.server_name);
    });
    return true;
}

} // namespace merovingian::database
