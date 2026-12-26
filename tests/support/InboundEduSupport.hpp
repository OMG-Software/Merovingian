// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// Delivers EDUs of remote.example.org to a runtime the way a federation transaction does, for the scenarios that count
// what one EDU costs.

#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/federation/EduDispositionResult.hpp"
#include "merovingian/federation/EduType.hpp"
#include "merovingian/federation/InboundEduEnvelope.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/LocalHttpRouter.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <string>
#include <string_view>
#include <utility>

namespace merovingian::tests
{

// Hands one EDU of remote.example.org to the runtime's own EDU sink.
[[nodiscard]] inline auto deliver_remote_edu(homeserver::ClientServerRuntime& runtime, federation::EduType type,
                                             std::string_view edu_type, std::string content)
    -> federation::EduDispositionResult
{
    auto envelope = federation::InboundEduEnvelope{};
    envelope.type = type;
    envelope.edu_type = std::string{edu_type};
    envelope.origin = "remote.example.org";
    envelope.content_json = std::move(content);
    homeserver::wire_federation_callbacks(runtime.homeserver);
    REQUIRE(runtime.homeserver.federation.edu_sink != nullptr);
    return runtime.homeserver.federation.edu_sink(envelope);
}

// The `index`th user that join_remote_users adds.
[[nodiscard]] inline auto remote_user_name(std::size_t index) -> std::string
{
    return "@u" + std::to_string(index) + ":remote.example.org";
}

// Joins @alice:example.org and `users` users of remote.example.org to `room_id`, in the membership rows only.
inline auto join_remote_users(homeserver::ClientServerRuntime& runtime, std::string_view room_id, std::size_t users)
    -> void
{
    auto& store = runtime.homeserver.database.persistent_store;
    store.memberships.push_back({std::string{room_id}, "@alice:example.org", "join", 1U});
    for (auto index = std::size_t{0U}; index < users; ++index)
    {
        store.memberships.push_back({std::string{room_id}, remote_user_name(index), "join", 1U});
    }
    database::rebuild_membership_index(store);
    database::rebuild_key_indexes(store);
}

} // namespace merovingian::tests
