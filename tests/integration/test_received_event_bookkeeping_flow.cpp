// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// ADR-0952 and ADR-0953: a received event is stored together with everything that follows from it (its state group, its
// place among the room's tips, the current state) or not at all; what an earlier version stored without that is
// completed at start-up and when the event is delivered again; and the changes of current state that follow from one
// event are one commit. Tag: [received_bookkeeping].
//
// The room is made through the client API. The events of the remote users are ingested as they are once their signature
// has been checked. Failures are forced in the in-memory backend; the restarts are on SQLite.
//
// Spec: docs/matrix-v1.19-spec/server-server-api.md "Checks performed on receipt of a PDU" and "Transactions".

#include "../support/InMemoryDatabaseConfig.hpp"
#include "../support/JsonTestSupport.hpp"
#include "../support/MasterKey.hpp"
#include "../support/RegistrationToken.hpp"
#include "../support/SqliteCloser.hpp"
#include "../support/TempDirectory.hpp"
#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/DatabaseBackend.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/PreparedStatement.hpp"
#include "merovingian/events/EventId.hpp"
#include "merovingian/events/StateResolutionLimits.hpp"
#include "merovingian/federation/FederationEndpoint.hpp"
#include "merovingian/federation/InboundPduEnvelope.hpp"
#include "merovingian/federation/PduIngestionResult.hpp"
#include "merovingian/federation/PduIngestionStatus.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/LocalHttpRouter.hpp"
#include "merovingian/homeserver/ReceivedEvent.hpp"
#include "merovingian/homeserver/StateBookkeeping.hpp"
#include "merovingian/homeserver/StoredRoomVersion.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <sqlite3.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace
{

using namespace merovingian;
using federation::PduIngestionStatus;
using tests::parse_object;
using tests::string_member;

constexpr auto alice = std::string_view{"@alice:remote.example.org"};
constexpr auto mallory = std::string_view{"@mallory:evil.example.org"};

[[nodiscard]] auto now_ms() -> std::int64_t
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
        .count();
}

[[nodiscard]] auto text(std::string_view value) -> canonicaljson::Value
{
    return canonicaljson::Value{std::string{value}};
}

[[nodiscard]] auto one_member(std::string_view key, canonicaljson::Value value) -> canonicaljson::Object
{
    auto object = canonicaljson::Object{};
    object.push_back(canonicaljson::make_member(std::string{key}, std::move(value)));
    return object;
}

[[nodiscard]] auto membership(std::string_view value) -> canonicaljson::Object
{
    return one_member("membership", text(value));
}

[[nodiscard]] auto id_array(std::vector<std::string> const& ids) -> canonicaljson::Value
{
    auto array = canonicaljson::Array{};
    for (auto const& id : ids)
    {
        array.push_back(canonicaljson::Value{id});
    }
    return canonicaljson::Value{std::move(array)};
}

[[nodiscard]] auto config_for(std::string const& sqlite_path, std::uint32_t max_tips_per_server) -> config::Config
{
    auto security = config::SecurityConfig{};
    security.secrets.master_key_file = tests::shared_master_key_file();
    tests::enable_token_registration(security);
    security.federation.enabled = true;
    security.federation.default_policy = "allow";
    security.federation.state_resolution.max_state_tips_per_server = max_tips_per_server;
    auto database = tests::in_memory_database_config();
    if (!sqlite_path.empty())
    {
        database.backend = config::DatabaseBackend::sqlite;
        database.sqlite_path = sqlite_path;
    }
    return {config::ServerConfig{},           config::ListenersConfig{}, database, security,
            config::ClientRateLimitsConfig{}, config::LogModulesConfig{}};
}

// A public room of version 12 that a local user made, in which alice of another server has the power of an
// administrator, and mallory of a third one has none.
class RemoteRoom final
{
public:
    explicit RemoteRoom(bool on_disk, std::uint32_t max_tips_per_server = 32U)
        : m_path{on_disk ? tests::unique_temporary_path("merovingian-received-bookkeeping", ".sqlite3").string()
                         : std::string{}}
        , m_max_tips_per_server{max_tips_per_server}
    {
        start();
        REQUIRE(
            client("POST", "/_matrix/client/v3/register", tests::registration_json("owner", "CorrectHorse7!")).status ==
            200U);
        auto const login = client("POST", "/_matrix/client/v3/login",
                                  R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"owner"},)"
                                  R"("password":"CorrectHorse7!","device_id":"OWNER"})");
        REQUIRE(login.status == 200U);
        m_token = *string_member(parse_object(login.body), "access_token");
        auto const created = client("POST", "/_matrix/client/v3/createRoom",
                                    R"({"preset":"public_chat","room_version":"12","power_level_content_override":)"
                                    R"({"users":{"@alice:remote.example.org":100}}})");
        REQUIRE(created.status == 200U);
        m_room = *string_member(parse_object(created.body), "room_id");
        for (auto const user : {alice, mallory})
        {
            REQUIRE(ingest(event("$join-" + std::string{user}, user, "m.room.member", std::string{user},
                                 membership("join"), tips()))
                        .status == PduIngestionStatus::accepted);
        }
    }

    ~RemoteRoom()
    {
        m_server.reset();
        if (!m_path.empty())
        {
            auto ignored = std::error_code{};
            std::ignore = std::filesystem::remove(m_path, ignored);
        }
    }
    RemoteRoom(RemoteRoom const&) = delete;
    auto operator=(RemoteRoom const&) -> RemoteRoom& = delete;
    RemoteRoom(RemoteRoom&&) = delete;
    auto operator=(RemoteRoom&&) -> RemoteRoom& = delete;

    [[nodiscard]] auto store() -> database::PersistentStore&
    {
        return m_server->runtime.homeserver.database.persistent_store;
    }

    [[nodiscard]] auto runtime() -> homeserver::HomeserverRuntime&
    {
        return m_server->runtime.homeserver;
    }

    [[nodiscard]] auto room() const -> std::string const&
    {
        return m_room;
    }

    [[nodiscard]] auto tips() -> std::vector<std::string>
    {
        return database::find_forward_extremities(store(), m_room);
    }

    [[nodiscard]] auto sorted_tips() -> std::vector<std::string>
    {
        auto sorted = tips();
        std::ranges::sort(sorted);
        return sorted;
    }

    // Stores the event, which is no state event, as one that was fetched to close a gap: an outlier whose state a peer
    // listed (ADR-0917).
    auto hold_with_listed_state(federation::InboundPduEnvelope const& envelope) -> void
    {
        auto const* const policy = homeserver::stored_room_version_policy(store(), m_room);
        REQUIRE(policy != nullptr);
        auto const limits = events::StateResolutionLimits{};
        auto received = homeserver::ReceivedEvent{};
        received.state_before =
            homeserver::compute_state_before(store(), m_room, *policy, envelope.prev_event_ids, limits);
        REQUIRE(received.state_before->ok);
        received.state_before->asserted = true;
        received.state_after = received.state_before->state;
        received.event.event_id = envelope.event_id;
        received.event.room_id = envelope.room_id;
        received.event.sender_user_id = envelope.sender;
        received.event.json = envelope.json;
        received.event.depth = envelope.depth;
        received.event.stream_ordering = runtime().database.next_stream_ordering++;
        received.event.prev_event_ids = envelope.prev_event_ids;
        received.event.auth_event_ids = envelope.auth_event_ids;
        received.event.status = "outlier";
        auto const ordering = received.event.stream_ordering;
        auto const stored =
            homeserver::store_received_event(store(), *policy, std::move(received), limits, ordering,
                                             [this](std::vector<database::PreparedStatement> const& statements, bool) {
                                                 return database::commit_persistent_transaction(store(), statements);
                                             });
        REQUIRE(stored);
        auto const group = database::find_event_state_group(store(), envelope.event_id);
        REQUIRE(group.has_value());
        REQUIRE(homeserver::state_group_is_asserted(store(), group.value_or("")));
    }

    [[nodiscard]] auto current(std::string_view type, std::string_view state_key = {}) -> std::string
    {
        return database::find_current_state_event_id(store(), m_room, type, state_key).value_or("");
    }

    [[nodiscard]] auto status(std::string_view event_id) -> std::string
    {
        return database::find_event_status(store(), event_id).value_or("not stored");
    }

    // The user's membership as the row says it and as the roster of the running server has it.
    [[nodiscard]] auto membership_row(std::string_view user) -> std::string
    {
        auto const* row = database::find_membership_row(store(), m_room, std::string{user});
        return row == nullptr ? std::string{"none"} : row->membership;
    }

    [[nodiscard]] auto is_in_roster(std::string_view user) -> bool
    {
        auto const& rooms = runtime().database.rooms;
        auto const found = std::ranges::find(rooms, m_room, &homeserver::LocalRoom::room_id);
        REQUIRE(found != rooms.end());
        return found->members.contains(user);
    }

    // An event as it is once its signature was checked. It names the auth events that the current state gives.
    [[nodiscard]] auto event(std::string const& event_id, std::string_view sender, std::string_view type,
                             std::optional<std::string> const& state_key, canonicaljson::Object content,
                             std::vector<std::string> const& prev) -> federation::InboundPduEnvelope
    {
        auto auth = std::vector<std::string>{current("m.room.power_levels")};
        auto const add_member = [&](std::string_view user) {
            if (auto const id = current("m.room.member", user);
                !id.empty() && std::ranges::find(auth, id) == auth.end())
            {
                auth.push_back(id);
            }
        };
        add_member(sender);
        if (type == "m.room.member")
        {
            add_member(state_key.value_or(""));
            auto const* member = canonicaljson_text(content, "membership");
            if (member != nullptr && *member == "join")
            {
                auth.push_back(current("m.room.join_rules"));
            }
        }
        auto depth = std::uint64_t{0U};
        for (auto const& id : prev)
        {
            auto const found = store().events.find(id);
            REQUIRE(found != store().events.end());
            depth = std::max(depth, found->depth + 1U);
        }
        // Later than every event before it, so that among equals the later of two changes wins.
        m_clock = std::max(m_clock + 1, now_ms());
        auto object = canonicaljson::Object{};
        object.push_back(canonicaljson::make_member("auth_events", id_array(auth)));
        object.push_back(canonicaljson::make_member("content", canonicaljson::Value{std::move(content)}));
        object.push_back(canonicaljson::make_member("depth", canonicaljson::Value{static_cast<std::int64_t>(depth)}));
        object.push_back(canonicaljson::make_member("origin_server_ts", canonicaljson::Value{m_clock}));
        object.push_back(canonicaljson::make_member("prev_events", id_array(prev)));
        object.push_back(canonicaljson::make_member("room_id", text(m_room)));
        object.push_back(canonicaljson::make_member("sender", text(sender)));
        if (state_key.has_value())
        {
            object.push_back(canonicaljson::make_member("state_key", text(*state_key)));
        }
        object.push_back(canonicaljson::make_member("type", text(type)));
        auto const hash = events::make_content_hash(canonicaljson::Value{object});
        REQUIRE(hash.error.empty());
        object.push_back(canonicaljson::make_member(
            "hashes", canonicaljson::Value{one_member("sha256", canonicaljson::Value{hash.sha256})}));
        auto const json = canonicaljson::serialize_canonical(canonicaljson::Value{std::move(object)});
        REQUIRE(json.error == canonicaljson::CanonicalJsonError::none);

        auto envelope = federation::InboundPduEnvelope{};
        envelope.event_id = event_id;
        envelope.room_id = m_room;
        envelope.room_version = "12";
        envelope.sender = std::string{sender};
        envelope.event_type = std::string{type};
        envelope.state_key = state_key;
        envelope.origin_server_ts = m_clock;
        envelope.depth = depth;
        envelope.prev_event_ids = prev;
        envelope.auth_event_ids = auth;
        envelope.json = json.output;
        envelope.origin = std::string{sender.substr(sender.find(':') + 1U)};
        return envelope;
    }

    [[nodiscard]] auto ban_of_mallory() -> federation::InboundPduEnvelope
    {
        return event("$ban", alice, "m.room.member", std::string{mallory}, membership("ban"), tips());
    }

    // A message of mallory on what the room was at `prev`, with her membership of then.
    [[nodiscard]] auto message_of_mallory(std::string const& event_id, std::vector<std::string> const& prev)
        -> federation::InboundPduEnvelope
    {
        auto content = one_member("body", text("still here"));
        content.push_back(canonicaljson::make_member("msgtype", text("m.text")));
        return event(event_id, mallory, "m.room.message", std::nullopt, std::move(content), prev);
    }

    auto ingest(federation::InboundPduEnvelope const& envelope) -> federation::PduIngestionResult
    {
        auto result = homeserver::ingest_pdu_event(runtime(), envelope);
        UNSCOPED_INFO(envelope.event_id << ": " << static_cast<int>(result.status) << " " << result.reason);
        return result;
    }

    auto stop() -> void
    {
        m_server.reset();
    }

    auto start() -> void
    {
        m_server = std::make_unique<homeserver::ClientServerStartResult>(
            homeserver::start_client_server(config_for(m_path, m_max_tips_per_server)));
        INFO(m_server->reason);
        REQUIRE(m_server->started);
        homeserver::wire_federation_callbacks(runtime());
        // No peer listens here, and nothing in this file waits for a delivery.
        runtime().dispatch_worker.reset();
    }

    // Changes the database behind a stopped server.
    auto change_on_disk(std::string const& sql) -> void
    {
        REQUIRE(m_server == nullptr);
        sqlite3* raw = nullptr;
        REQUIRE(sqlite3_open_v2(m_path.c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK);
        auto const connection = std::unique_ptr<sqlite3, tests::SqliteCloser>{raw};
        INFO(sql);
        REQUIRE(sqlite3_exec(raw, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK);
    }

    auto client(std::string const& method, std::string const& target, std::string const& body)
        -> homeserver::LocalHttpResponse
    {
        return homeserver::handle_client_server_request(m_server->runtime, {method, target, m_token, body}).response;
    }

private:
    [[nodiscard]] static auto canonicaljson_text(canonicaljson::Object const& object, std::string_view key)
        -> std::string const*
    {
        auto const found = std::ranges::find_if(object, [key](auto const& member) {
            return member.key == key;
        });
        return found == object.end() ? nullptr : std::get_if<std::string>(&found->value->storage());
    }

    std::string m_path;
    std::uint32_t m_max_tips_per_server;
    std::unique_ptr<homeserver::ClientServerStartResult> m_server{};
    std::string m_token{};
    std::string m_room{};
    std::int64_t m_clock{0};
};

// The ban is in force for every reader of it: the state, the membership row and the roster.
auto check_banned(RemoteRoom& room) -> void
{
    CHECK(room.current("m.room.member", mallory) == "$ban");
    CHECK(room.membership_row(mallory) == "ban");
    CHECK_FALSE(room.is_in_roster(mallory));
}

} // namespace

SCENARIO("A ban whose bookkeeping cannot be committed is not half stored, and takes effect when it comes again",
         "[integration][pdu_ingestion][received_bookkeeping][security]")
{
    // The commits that followed the one with the event in earlier versions.
    auto const failing = GENERATE(std::string{"insert_state_group"}, std::string{"upsert_event_state_group"},
                                  std::string{"insert_forward_extremity"});
    GIVEN("a room with an administrator and a member of other servers; the write of " + failing + " fails once")
    {
        auto room = RemoteRoom{false};
        auto const before_ban = room.tips();
        auto const ban = room.ban_of_mallory();
        auto const attack = room.message_of_mallory("$attack", before_ban);
        database::force_persist_failure_for_statement(room.store(), failing);

        WHEN("the administrator's server delivers the ban")
        {
            auto const first = room.ingest(ban).status;
            auto const stored_as = room.status("$ban");
            auto const current_after_failure = room.current("m.room.member", mallory);

            THEN("it is either in force or not stored, and it was not answered as handled for good")
            {
                CHECK(first != PduIngestionStatus::accepted);
                CHECK(stored_as == "not stored");
                CHECK(current_after_failure != "$ban");
            }

            AND_WHEN("it is delivered again and the banned user's server sends a message on older history")
            {
                auto const second = room.ingest(ban).status;
                auto const attacked = room.ingest(attack).status;

                THEN("the ban stays in force")
                {
                    CHECK(second == PduIngestionStatus::accepted);
                    CHECK(attacked == PduIngestionStatus::soft_failed);
                    CHECK(room.tips() == std::vector<std::string>{"$ban"});
                    check_banned(room);
                }
            }
        }
    }
}

SCENARIO("A membership event whose bookkeeping cannot be committed is refused and stored on the next try",
         "[integration][pdu_ingestion][received_bookkeeping][security]")
{
    auto const failing = GENERATE(std::string{"insert_state_group"}, std::string{"upsert_event_state_group"},
                                  std::string{"insert_forward_extremity"});
    GIVEN("a room whose member leaves through /send_leave; the write of " + failing + " fails once")
    {
        auto room = RemoteRoom{false};
        auto const leave =
            room.event("$leave", mallory, "m.room.member", std::string{mallory}, membership("leave"), room.tips());
        auto const send_leave = [&] {
            return room.runtime().federation.membership_acceptor(federation::FederationEndpoint::send_leave,
                                                                 room.room(), "$leave", leave);
        };
        database::force_persist_failure_for_statement(room.store(), failing);

        WHEN("the leave is sent twice")
        {
            auto const first = send_leave();
            auto const stored_as = room.status("$leave");
            auto const second = send_leave();

            THEN("the first try changes nothing and says so, and the second one is complete")
            {
                CHECK_FALSE(first.accepted);
                CHECK(first.status >= 500U);
                CHECK(stored_as == "not stored");
                CHECK(second.accepted);
                CHECK(room.current("m.room.member", mallory) == "$leave");
                CHECK(room.membership_row(mallory) == "leave");
                CHECK(room.tips() == std::vector<std::string>{"$leave"});
                CHECK(database::find_event_state_group(room.store(), "$leave").has_value());
            }
        }
    }
}

SCENARIO("What a received event changes in the current state is one commit, however many keys it is",
         "[integration][pdu_ingestion][received_bookkeeping][state_commits][security]")
{
    GIVEN("a fork in which the administrator's server set many keys")
    {
        // The commits of one event that changes the current value of `keys` keys.
        auto const commits_of_flip = [](int keys) {
            auto room = RemoteRoom{false};
            auto const fork = room.tips();
            // One branch sets every key, and then the room moves to a branch that does not know them.
            auto branch = fork;
            for (auto index = 0; index < keys; ++index)
            {
                auto const id = "$key-" + std::to_string(index);
                auto change = room.event(id, alice, "org.example.key", std::to_string(index),
                                         one_member("value", text("one")), branch);
                REQUIRE(room.ingest(change).status == PduIngestionStatus::accepted);
                branch = {id};
            }
            // The keys are taken out of the current state, as if another branch had been current.
            auto removed = std::vector<std::pair<std::string, std::string>>{};
            for (auto index = 0; index < keys; ++index)
            {
                removed.emplace_back("org.example.key", std::to_string(index));
            }
            REQUIRE(database::remove_current_state_rows(room.store(), room.room(), removed, {}));
            auto const topic =
                room.event("$topic", alice, "m.room.topic", "", one_member("topic", text("flip")), branch);
            auto const before = database::committed_transaction_count(room.store());
            REQUIRE(room.ingest(topic).status == PduIngestionStatus::accepted);
            auto const commits = database::committed_transaction_count(room.store()) - before;
            for (auto index = 0; index < keys; ++index)
            {
                CHECK(room.current("org.example.key", std::to_string(index)) == "$key-" + std::to_string(index));
            }
            return commits;
        };

        WHEN("one event changes the current value of 2 keys, and one of 40")
        {
            auto const few = commits_of_flip(2);
            auto const many = commits_of_flip(40);

            THEN("both cost the same number of commits")
            {
                CHECK(many == few);
            }
        }
    }
}

SCENARIO("A ban that an earlier version stored without its bookkeeping is completed at the next start",
         "[integration][pdu_ingestion][received_bookkeeping][repair][security]")
{
    GIVEN("a room on SQLite in which the ban was received")
    {
        auto room = RemoteRoom{true};
        auto const before_ban = room.tips();
        auto const join = room.current("m.room.member", mallory);
        auto const attack = room.message_of_mallory("$attack", before_ban);
        REQUIRE(room.ingest(room.ban_of_mallory()).status == PduIngestionStatus::accepted);
        REQUIRE(before_ban.size() == 1U);
        auto const old_tip = "DELETE FROM forward_extremities WHERE event_id = '$ban';"
                             "INSERT INTO forward_extremities VALUES ('" +
                             room.room() + "', '" + before_ban.front() + "');";
        auto const no_mapping = std::string{"DELETE FROM event_state_groups WHERE event_id = '$ban';"};
        auto const no_group = std::string{"DELETE FROM state_group_state WHERE state_group_id = 'sg:$ban';"
                                          "DELETE FROM state_groups WHERE state_group_id = 'sg:$ban';"};
        // What the next message on older history then made of it.
        auto const undone = "UPDATE current_state SET event_id = '" + join +
                            "' WHERE event_type = 'm.room.member' AND state_key = '" + std::string{mallory} +
                            "';UPDATE membership SET membership = 'join' WHERE user_id = '" + std::string{mallory} +
                            "';";
        // The room and its ID are new for each kind, so only the kind is generated.
        auto const kind = GENERATE(0U, 1U, 2U, 3U, 4U);
        auto const damage =
            std::array{
                std::pair{std::string{"stopped before the state group"},                  no_mapping + no_group + old_tip         },
                std::pair{std::string{"stopped between the state group and its mapping"}, no_mapping + old_tip                    },
                std::pair{std::string{"stopped before the tips"},                         old_tip                                 },
                std::pair{std::string{"undone since"},                                    no_mapping + no_group + old_tip + undone},
                std::pair{std::string{"undone since, with the group without a mapping"},  no_mapping + old_tip + undone           }
        }
                .at(kind);

        WHEN("the bookkeeping of the ban is missing, " + damage.first + ", and the server starts")
        {
            room.stop();
            room.change_on_disk(damage.second);
            room.start();
            auto const attacked = room.ingest(attack).status;

            THEN("the ban is in force before anything arrives and stays so")
            {
                CHECK(attacked == PduIngestionStatus::soft_failed);
                CHECK(room.tips() == std::vector<std::string>{"$ban"});
                check_banned(room);
            }

            AND_WHEN("the administrator's server sends an event on top of the ban, and the server starts again")
            {
                auto const topic = room.event("$topic", alice, "m.room.topic", "",
                                              one_member("topic", text("after the ban")), {"$ban"});
                auto const accepted = room.ingest(topic).status;
                room.stop();
                room.start();

                THEN("it is accepted, and nothing is repaired twice")
                {
                    CHECK(accepted == PduIngestionStatus::accepted);
                    CHECK(room.tips() == std::vector<std::string>{"$topic"});
                    CHECK(room.current("m.room.topic") == "$topic");
                    check_banned(room);
                }
            }
        }
    }
}

SCENARIO("A ban stored without its state group is completed at the next start although the room went on without it",
         "[integration][pdu_ingestion][received_bookkeeping][repair][security]")
{
    GIVEN("a room on SQLite whose tip is a message of the banned user beside the ban, which has no state group")
    {
        auto room = RemoteRoom{true};
        auto const before_ban = room.tips();
        auto const ban = room.ban_of_mallory();
        auto const attack = room.message_of_mallory("$attack", before_ban);
        auto const join = room.current("m.room.member", mallory);
        REQUIRE(room.ingest(room.message_of_mallory("$beside", before_ban)).status == PduIngestionStatus::accepted);
        REQUIRE(room.ingest(ban).status == PduIngestionStatus::accepted);
        room.stop();
        room.change_on_disk("DELETE FROM event_state_groups WHERE event_id = '$ban';"
                            "DELETE FROM forward_extremities WHERE event_id = '$ban';"
                            "UPDATE current_state SET event_id = '" +
                            join + "' WHERE event_type = 'm.room.member' AND state_key = '" + std::string{mallory} +
                            "';UPDATE membership SET membership = 'join' WHERE user_id = '" + std::string{mallory} +
                            "';");

        WHEN("the server starts")
        {
            room.start();
            auto const attacked = room.ingest(attack).status;
            auto tips = room.tips();
            std::ranges::sort(tips);

            THEN("the ban is a tip beside the message, and in force")
            {
                CHECK(attacked == PduIngestionStatus::soft_failed);
                CHECK(tips == std::vector<std::string>{"$ban", "$beside"});
                check_banned(room);
            }
        }
    }
}

SCENARIO("A ban whose state row a start puts back takes its user out of the room at that start",
         "[integration][pdu_ingestion][received_bookkeeping][repair][security][adr-0957]")
{
    GIVEN("a room on SQLite with a ban that has no state row, and in which no event has a state group")
    {
        auto room = RemoteRoom{true};
        REQUIRE(room.ingest(room.ban_of_mallory()).status == PduIngestionStatus::accepted);
        room.stop();
        // Without the state before it the ban cannot be finished, so only the repair of missing rows can put it back.
        room.change_on_disk("DELETE FROM event_state_groups;"
                            "DELETE FROM current_state WHERE event_type = 'm.room.member' AND state_key = '" +
                            std::string{mallory} + "';UPDATE membership SET membership = 'join' WHERE user_id = '" +
                            std::string{mallory} + "';");

        WHEN("the server starts")
        {
            room.start();

            THEN("the ban is in the state, the membership row and the roster at once, not only after another start")
            {
                check_banned(room);
            }
        }
    }
}

SCENARIO("A ban without its bookkeeping is in force at the start that puts back the create event's state row",
         "[integration][pdu_ingestion][received_bookkeeping][repair][security][adr-0957]")
{
    GIVEN("a room on SQLite whose create event has no state row, with a ban that was stored without its bookkeeping")
    {
        auto room = RemoteRoom{true};
        auto const join = room.current("m.room.member", mallory);
        auto const create = room.current("m.room.create");
        auto const before_ban = room.tips();
        REQUIRE(before_ban.size() == 1U);
        REQUIRE(room.ingest(room.ban_of_mallory()).status == PduIngestionStatus::accepted);
        room.stop();
        // Without the create event the room has no version, so the ban cannot be finished before the repair.
        room.change_on_disk("DELETE FROM event_state_groups WHERE event_id IN ('$ban', '" + create +
                            "');DELETE FROM current_state WHERE event_type = 'm.room.create';"
                            "DELETE FROM forward_extremities WHERE event_id = '$ban';"
                            "INSERT INTO forward_extremities VALUES ('" +
                            room.room() + "', '" + before_ban.front() + "');UPDATE current_state SET event_id = '" +
                            join + "' WHERE event_type = 'm.room.member' AND state_key = '" + std::string{mallory} +
                            "';UPDATE membership SET membership = 'join' WHERE user_id = '" + std::string{mallory} +
                            "';");

        WHEN("the server starts")
        {
            room.start();

            THEN("the create event is current again and the ban is in force, not only after another start")
            {
                CHECK(room.current("m.room.create") == create);
                CHECK(room.tips() == std::vector<std::string>{"$ban"});
                check_banned(room);
            }
        }
    }
}

SCENARIO("A start leaves alone what is no unfinished event",
         "[integration][pdu_ingestion][received_bookkeeping][repair]")
{
    GIVEN("a room on SQLite with two tips and an accepted event that neither of them descends from")
    {
        auto room = RemoteRoom{true};
        auto const root = room.tips();
        auto const set = [&](std::string const& id, std::string_view type, std::vector<std::string> const& prev) {
            REQUIRE(room.ingest(room.event(id, alice, type, "", one_member("topic", text(id)), prev)).status ==
                    PduIngestionStatus::accepted);
        };
        set("$one", "m.room.topic", root);
        set("$two", "org.example.other", root);
        set("$three", "org.example.third", root);
        auto tips = std::vector<std::string>{"$one", "$two"};

        WHEN("the third branch is no tip, as after ADR-0225 or past the limit of tips, and the server starts")
        {
            room.stop();
            room.change_on_disk("DELETE FROM forward_extremities WHERE event_id = '$three';");
            room.start();
            auto after = room.tips();
            std::ranges::sort(after);

            THEN("the tips are what they were")
            {
                CHECK(after == tips);
            }
        }
    }
}

// The limit is on what a server can make this one resolve (ADR-0602), so no later step may add what it refused.
SCENARIO("An event that the limit of tips refused does not become one when it is sent again or at a start",
         "[integration][pdu_ingestion][received_bookkeeping][repair][security]")
{
    GIVEN("a server at its limit of two tips, with two more events refused, all on an event with a listed state")
    {
        auto room = RemoteRoom{true, 2U};
        auto const parent =
            room.event("$parent", alice, "m.room.message", std::nullopt, one_member("body", text("p")), room.tips());
        room.hold_with_listed_state(parent);
        auto events = std::vector<federation::InboundPduEnvelope>{};
        for (auto const* const id : {"$one", "$two", "$three", "$four"})
        {
            events.push_back(room.event(id, alice, "org.example.key", id, one_member("value", text(id)), {"$parent"}));
            REQUIRE(room.ingest(events.back()).status == PduIngestionStatus::accepted);
        }
        // Its own delivery makes the parent a tip, in the place of the one it cites.
        REQUIRE(room.ingest(parent).status == PduIngestionStatus::accepted);
        auto const expected = std::vector<std::string>{"$one", "$parent", "$two"};
        REQUIRE(room.sorted_tips() == expected);

        WHEN("the server sends all of them again")
        {
            for (auto const& event : events)
            {
                CHECK(room.ingest(event).status == PduIngestionStatus::already_stored);
            }

            THEN("the tips are what they were")
            {
                CHECK(room.sorted_tips() == expected);
            }
        }

        WHEN("this server starts again")
        {
            room.stop();
            room.start();

            THEN("the tips are what they were")
            {
                CHECK(room.sorted_tips() == expected);
            }
        }
    }
}

SCENARIO("A ban stored without its state group is completed when its server sends it again",
         "[integration][pdu_ingestion][received_bookkeeping][repair][security]")
{
    GIVEN("a running server that holds the ban with its state row and nothing else")
    {
        auto room = RemoteRoom{false};
        auto const before_ban = room.tips();
        auto const ban = room.ban_of_mallory();
        auto const attack = room.message_of_mallory("$attack", before_ban);
        auto half = database::PersistentEvent{};
        half.event_id = ban.event_id;
        half.room_id = ban.room_id;
        half.sender_user_id = ban.sender;
        half.json = ban.json;
        half.depth = ban.depth;
        half.stream_ordering = room.runtime().database.next_stream_ordering++;
        half.prev_event_ids = ban.prev_event_ids;
        half.auth_event_ids = ban.auth_event_ids;
        half.status = "accepted";
        auto const ordering = half.stream_ordering;
        auto const half_stored = database::store_event_with_state(
            room.store(), std::move(half),
            database::PersistentStateEvent{room.room(), "m.room.member", std::string{mallory}, "$ban"},
            database::MembershipProjection{std::string{mallory}, "ban", ordering, std::nullopt});
        REQUIRE(half_stored);

        WHEN("the ban is delivered again and then the banned user's server sends a message on older history")
        {
            auto const again = room.ingest(ban).status;
            auto const attacked = room.ingest(attack).status;

            THEN("the ban is complete and stays in force")
            {
                CHECK(again == PduIngestionStatus::already_stored);
                CHECK(attacked == PduIngestionStatus::soft_failed);
                CHECK(database::find_event_state_group(room.store(), "$ban").has_value());
                CHECK(room.tips() == std::vector<std::string>{"$ban"});
                CHECK(room.current("m.room.member", mallory) == "$ban");
                CHECK(room.membership_row(mallory) == "ban");
            }
        }

        WHEN("the write that would complete it fails")
        {
            database::force_persist_failure_for_statement(room.store(), "insert_state_group");
            auto const again = room.ingest(ban).status;

            THEN("the event is not answered as handled")
            {
                CHECK(again != PduIngestionStatus::already_stored);
                CHECK(again != PduIngestionStatus::accepted);
            }
        }
    }
}
