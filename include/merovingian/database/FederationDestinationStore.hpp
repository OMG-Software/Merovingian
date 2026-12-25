// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <span>
#include <string>

namespace merovingian::database
{

struct PersistentStore;

// Deletes the retry state of `server_names` from `federation_destinations`, in one transaction, and then from
// `PersistentStore::federation_destinations`. True when every row is gone, also when there was none; false only when
// the commit fails, with memory unchanged. Takes no lock: the caller serialises every use of the vector, as the
// dispatch worker does with its own mutex.
[[nodiscard]] auto forget_federation_destinations(PersistentStore& store,
                                                  std::span<std::string const> server_names) -> bool;

} // namespace merovingian::database
