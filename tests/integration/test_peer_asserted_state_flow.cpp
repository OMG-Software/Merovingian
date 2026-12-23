// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// ADR-0917 to ADR-0919: what this server concludes from a list of room state that one peer gave it (/state_ids), and
// what it does with an event it holds only because another event named it. Tags: [pdu_ingestion][peer_state].
//
// The room is made through the client API, the remote users join through make_join and send_join, every PDU arrives in
// a signed PUT /send, and what this server asks a peer for goes over TLS to a server of the test. Two servers take
// part: `honest`, which holds the whole room and answers truthfully, and `hostile`, which answers truthfully except
// where a scenario gives it a false list.
//
// Spec: docs/matrix-v1.19-spec/server-server-api.md "Checks performed on receipt of a PDU", "Rejection" and "Soft
// failure"; docs/matrix-v1.19-spec/rooms/v10.md "Rejected events".

#include "../FederationSigningTestSupport.hpp"
#include "../support/MasterKey.hpp"
#include "../support/RegistrationToken.hpp"
#include "../support/TempDirectory.hpp"
#include "../support/TlsMockServer.hpp"
#include "ScratchPostgresqlDatabase.hpp"
#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/core/QueryParams.hpp"
#include "merovingian/core/SocketHandle.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/events/EventSigner.hpp"
#include "merovingian/federation/OutboundCall.hpp"
#include "merovingian/federation/OutboundTransactionSupport.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/DeferredPduRetry.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/LocalHttpRequest.hpp"
#include "merovingian/homeserver/LocalHttpResponse.hpp"
#include "merovingian/homeserver/LocalHttpRouter.hpp"
#include "merovingian/homeserver/StateBookkeeping.hpp"
#include "merovingian/homeserver/StopFlag.hpp"
#include "merovingian/homeserver/TestOnlyForcedOutboundResolution.hpp"
#include "merovingian/net/TcpAcceptor.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <tuple>
#include <utility>
#include <variant>
#include <vector>

namespace
{

using namespace merovingian;

// "type|state_key" -> event ID.
using StateMap = std::map<std::string, std::string>;
using Content = std::vector<std::pair<std::string, canonicaljson::Value>>;

auto const local = std::string{"local.example.org"};
auto const honest = std::string{"203.0.113.20"};
auto const hostile = std::string{"203.0.113.66"};
auto const admin = "@admin:" + local;
auto const carol = "@carol:" + honest;
auto const dave = "@dave:" + honest;
auto const zoe = "@zoe:" + honest;
auto const bob = "@bob:" + hostile;
auto const mallory = "@mallory:" + hostile;
constexpr auto peer_key_id = "ed25519:peer";

[[nodiscard]] auto seed_of(std::string const& server) -> std::string
{
    return "peer-state-seed-" + server;
}

[[nodiscard]] auto server_of(std::string const& user) -> std::string
{
    return user.substr(user.find(':') + 1U);
}

[[nodiscard]] auto text(std::string value) -> canonicaljson::Value
{
    return canonicaljson::Value{std::move(value)};
}

[[nodiscard]] auto number(std::int64_t value) -> canonicaljson::Value
{
    return canonicaljson::Value{value};
}

[[nodiscard]] auto object(Content members) -> canonicaljson::Object
{
    auto result = canonicaljson::Object{};
    for (auto& [key, value] : members)
    {
        result.push_back(canonicaljson::make_member(key, std::move(value)));
    }
    return result;
}

[[nodiscard]] auto texts(std::vector<std::string> const& values) -> canonicaljson::Value
{
    auto result = canonicaljson::Array{};
    for (auto const& value : values)
    {
        result.push_back(text(value));
    }
    return canonicaljson::Value{std::move(result)};
}

[[nodiscard]] auto parsed(std::string const& json) -> canonicaljson::Object
{
    auto const value = canonicaljson::parse_lossless(json);
    REQUIRE(value.error == canonicaljson::ParseError::none);
    return std::get<canonicaljson::Object>(value.value.storage());
}

[[nodiscard]] auto serialized(canonicaljson::Object value) -> std::string
{
    auto result = canonicaljson::serialize_canonical(canonicaljson::Value{std::move(value)});
    REQUIRE(result.error == canonicaljson::CanonicalJsonError::none);
    return result.output;
}

[[nodiscard]] auto member_of(canonicaljson::Object const& value, std::string_view key) -> canonicaljson::Value const*
{
    auto const found = std::ranges::find(value, key, [](auto const& member) {
        return std::string_view{member.key};
    });
    return found == value.end() ? nullptr : found->value.get();
}

[[nodiscard]] auto text_member(canonicaljson::Object const& value, std::string_view key) -> std::string
{
    auto const* found = member_of(value, key);
    auto const* string = found == nullptr ? nullptr : std::get_if<std::string>(&found->storage());
    return string == nullptr ? std::string{} : *string;
}

[[nodiscard]] auto list_member(canonicaljson::Object const& value, std::string_view key) -> std::vector<std::string>
{
    auto result = std::vector<std::string>{};
    if (auto const* found = member_of(value, key); found != nullptr)
    {
        for (auto const& entry : std::get<canonicaljson::Array>(found->storage()))
        {
            result.push_back(std::get<std::string>(entry.storage()));
        }
    }
    return result;
}

[[nodiscard]] auto message(std::string body) -> canonicaljson::Object
{
    return object({
        {"msgtype", text("m.text")       },
        {"body",    text(std::move(body))}
    });
}

[[nodiscard]] auto membership(std::string value) -> canonicaljson::Object
{
    return object({
        {"membership", text(std::move(value))}
    });
}

[[nodiscard]] auto event_ids_of(StateMap const& state) -> std::vector<std::string>
{
    auto ids = std::vector<std::string>{};
    for (auto const& entry : state)
    {
        ids.push_back(entry.second);
    }
    return ids;
}

struct RoomEvent final
{
    std::string id{};
    std::string json{};
    std::string type{};
    std::string state_key{};
    std::string sender{};
    bool is_state{false};
    std::vector<std::string> prev{};
    std::int64_t depth{0};
    int sequence{0};
};

// The room as the honest server knows it.
class RoomHistory final
{
public:
    auto add(RoomEvent event) -> void
    {
        event.sequence = ++m_sequence;
        auto const id = event.id;
        m_events.insert_or_assign(id, std::move(event));
    }

    [[nodiscard]] auto contains(std::string const& id) const -> bool
    {
        return m_events.contains(id);
    }

    [[nodiscard]] auto at(std::string const& id) const -> RoomEvent const&
    {
        return m_events.at(id);
    }

    [[nodiscard]] auto events() const -> std::map<std::string, RoomEvent> const&
    {
        return m_events;
    }

    // Of two events for one key the room keeps the descendant and, of concurrent ones, the later. That is what the
    // room versions' resolution gives for the few concurrent changes these scenarios make.
    [[nodiscard]] auto before(std::vector<std::string> const& prev) const -> StateMap
    {
        auto state = StateMap{};
        for (auto const& parent : prev)
        {
            for (auto const& [key, id] : after(parent))
            {
                auto const held = state.find(key);
                if (held == state.end() || m_events.at(id).sequence > m_events.at(held->second).sequence)
                {
                    state[key] = id;
                }
            }
        }
        return state;
    }

    [[nodiscard]] auto after(std::string const& id) const -> StateMap const&
    {
        if (auto const known = m_after.find(id); known != m_after.end())
        {
            return known->second;
        }
        auto const& event = m_events.at(id);
        auto state = before(event.prev);
        if (event.is_state)
        {
            state[event.type + "|" + event.state_key] = id;
        }
        return m_after.emplace(id, std::move(state)).first->second;
    }

    [[nodiscard]] auto auth_chain(std::vector<std::string> ids) const -> std::vector<std::string>
    {
        auto seen = std::set<std::string>{};
        for (auto next = std::size_t{0U}; next < ids.size(); ++next)
        {
            if (seen.insert(ids[next]).second)
            {
                std::ranges::copy(list_member(parsed(m_events.at(ids[next]).json), "auth_events"),
                                  std::back_inserter(ids));
            }
        }
        return {seen.begin(), seen.end()};
    }

private:
    std::map<std::string, RoomEvent> m_events{};
    mutable std::map<std::string, StateMap> m_after{};
    int m_sequence{0};
};

// One HTTPS endpoint. It answers one connection after another; a recovery makes one request at a time.
class PeerEndpoint final
{
public:
    PeerEndpoint(homeserver::TlsServerContext& tls, std::function<std::string(std::string const&)> answer)
        : m_answer{std::move(answer)}
    {
        REQUIRE(m_acceptor.bind("127.0.0.1", 0U).ok);
        m_thread = std::thread{[this, &tls] {
            while (!m_stopped)
            {
                if (auto const descriptor = tests::tls_mock::accept_loopback(m_acceptor, 20); descriptor >= 0)
                {
                    serve(tls, descriptor);
                }
            }
        }};
    }

    ~PeerEndpoint()
    {
        m_stopped = true;
        m_thread.join();
    }

    PeerEndpoint(PeerEndpoint const&) = delete;
    auto operator=(PeerEndpoint const&) -> PeerEndpoint& = delete;
    PeerEndpoint(PeerEndpoint&&) = delete;
    auto operator=(PeerEndpoint&&) -> PeerEndpoint& = delete;

    [[nodiscard]] auto port() const -> std::uint16_t
    {
        return m_acceptor.bound_port();
    }

private:
    auto serve(homeserver::TlsServerContext& tls, int descriptor) -> void
    {
        auto const socket = core::SocketHandle{descriptor};
        auto accepted = homeserver::accept_tls_connection(tls, descriptor, 3000);
        if (!accepted.connection.has_value())
        {
            return;
        }
        auto buffer = std::array<char, 16384>{};
        auto request = std::string{};
        auto wanted = std::optional<std::size_t>{};
        while (!wanted.has_value() || request.size() < *wanted)
        {
            auto const count = accepted.connection->read(buffer.data(), buffer.size());
            if (count <= 0)
            {
                return;
            }
            request.append(buffer.data(), static_cast<std::size_t>(count));
            auto const headers_end = request.find("\r\n\r\n");
            if (!wanted.has_value() && headers_end != std::string::npos)
            {
                auto const length = request.find("Content-Length: ");
                wanted = headers_end + 4U + (length < headers_end ? std::stoul(request.substr(length + 16U, 12U)) : 0U);
            }
        }
        std::ignore = accepted.connection->write(m_answer(request));
    }

    net::TcpAcceptor m_acceptor{};
    std::function<std::string(std::string const&)> m_answer;
    std::atomic<bool> m_stopped{false};
    std::thread m_thread{};
};

class ScratchDirectory final
{
public:
    ScratchDirectory()
    {
        std::filesystem::create_directory(path);
    }
    ~ScratchDirectory() noexcept
    {
        auto ignored = std::error_code{};
        std::ignore = std::filesystem::remove_all(path, ignored);
    }
    ScratchDirectory(ScratchDirectory const&) = delete;
    auto operator=(ScratchDirectory const&) -> ScratchDirectory& = delete;
    ScratchDirectory(ScratchDirectory&&) = delete;
    auto operator=(ScratchDirectory&&) -> ScratchDirectory& = delete;

    std::filesystem::path path{tests::unique_temporary_path("merovingian-peer-state", "")};
};

[[nodiscard]] auto config_in(std::filesystem::path const& directory,
                             std::string const& postgresql_uri) -> config::Config
{
    auto server = config::ServerConfig{};
    server.server_name = local;
    auto security = config::SecurityConfig{};
    security.federation.enabled = true;
    security.secrets.master_key_file = tests::shared_master_key_file();
    tests::enable_token_registration(security);
    auto database = config::DatabaseConfig{};
    if (postgresql_uri.empty())
    {
        database.backend = config::DatabaseBackend::sqlite;
        database.sqlite_path = (directory / "peer-state.sqlite3").string();
    }
    else
    {
        auto const uri_file = directory / "database-uri";
        {
            auto output = std::ofstream{uri_file};
            output << postgresql_uri << '\n';
        }
        std::filesystem::permissions(uri_file, std::filesystem::perms::owner_read);
        database.backend = config::DatabaseBackend::postgresql;
        database.uri_file = uri_file.string();
    }
    return {std::move(server),   config::ListenersConfig{},        std::move(database),
            std::move(security), config::ClientRateLimitsConfig{}, config::LogModulesConfig{}};
}

// The server under test, a public room with its administrator, bob of the hostile server and carol and dave of the
// honest one, and both peers.
class PeerStateFixture final
{
public:
    explicit PeerStateFixture(std::string version, std::string const& postgresql_uri = {})
        : m_version{std::move(version)}
        , m_config{config_in(m_directory.path, postgresql_uri)}
    {
        REQUIRE(m_tls.ok());
        m_honest_peer = std::make_unique<PeerEndpoint>(*m_tls.context, [this](std::string const& request) {
            return answer(request, false);
        });
        m_hostile_peer = std::make_unique<PeerEndpoint>(*m_tls.context, [this](std::string const& request) {
            return answer(request, true);
        });
        start();
        auto const registered =
            client("POST", "/_matrix/client/v3/register", tests::registration_json("admin", "Corr3ct-horse-battery!"));
        REQUIRE(registered.status == 200U);
        m_token = text_member(parsed(registered.body), "access_token");
        auto const created = client("POST", "/_matrix/client/v3/createRoom",
                                    R"({"preset":"public_chat","room_version":")" + m_version + "\"}");
        REQUIRE(created.status == 200U);
        room = text_member(parsed(created.body), "room_id");
        learn_local_events();
        join(bob);
        join(carol);
        join(dave);
    }

    ~PeerStateFixture()
    {
        m_server.reset();
        m_honest_peer.reset();
        m_hostile_peer.reset();
    }
    PeerStateFixture(PeerStateFixture const&) = delete;
    auto operator=(PeerStateFixture const&) -> PeerStateFixture& = delete;
    PeerStateFixture(PeerStateFixture&&) = delete;
    auto operator=(PeerStateFixture&&) -> PeerStateFixture& = delete;

    [[nodiscard]] auto runtime() -> homeserver::HomeserverRuntime&
    {
        return m_server->runtime.homeserver;
    }

    [[nodiscard]] auto store() -> database::PersistentStore&
    {
        return runtime().database.persistent_store;
    }

    auto restart() -> void
    {
        m_server.reset();
        start();
    }

    // The room's state before the next honest event.
    [[nodiscard]] auto state() -> StateMap
    {
        auto const lock = std::scoped_lock{m_history_mutex};
        return m_history.before(tips);
    }

    // The power levels of the room with `users` beside its creator, who is named only where the version allows it.
    [[nodiscard]] auto levels(std::vector<std::pair<std::string, std::int64_t>> users) const -> canonicaljson::Object
    {
        if (m_version != "12")
        {
            users.emplace_back(admin, 100);
        }
        auto entries = canonicaljson::Object{};
        for (auto const& [user, level] : users)
        {
            entries.push_back(canonicaljson::make_member(user, number(level)));
        }
        return object({
            {"users",         canonicaljson::Value{std::move(entries)}},
            {"ban",           number(50)                              },
            {"kick",          number(50)                              },
            {"state_default", number(50)                              },
            {"invite",        number(0)                               }
        });
    }

    // The administrator changes the state through the client API. The ID of the new event.
    auto set_state(std::string const& type, canonicaljson::Object content) -> std::string
    {
        auto const answered = client("PUT", room_path() + "/state/" + type, serialized(std::move(content)));
        INFO(answered.body);
        REQUIRE(answered.status == 200U);
        learn_local_events();
        return text_member(parsed(answered.body), "event_id");
    }

    auto say_locally(std::string const& body) -> void
    {
        auto const answered = client("PUT", room_path() + "/send/m.room.message/t" + std::to_string(++m_transactions),
                                     serialized(message(body)));
        INFO(answered.body);
        REQUIRE(answered.status == 200U);
        learn_local_events();
    }

    // An event of a remote user on `prev`, with the auth_events the specification selects from `known`, or from the
    // true state before it. A `secret` event is served like any other but is not part of the honest server's room.
    auto compose(std::string const& sender, std::string const& type, std::optional<std::string> const& state_key,
                 canonicaljson::Object content, std::vector<std::string> const& prev,
                 std::optional<StateMap> const& known = std::nullopt, bool secret = false) -> RoomEvent
    {
        auto const lock = std::scoped_lock{m_history_mutex};
        auto const state_before = known.value_or(m_history.before(prev));
        auto wanted = std::set<std::string>{"m.room.power_levels|", "m.room.member|" + sender};
        auto cosigner = std::string{};
        if (m_version != "12")
        {
            wanted.insert("m.room.create|");
        }
        if (type == "m.room.member")
        {
            wanted.insert("m.room.member|" + *state_key);
            if (text_member(content, "membership") == "join")
            {
                wanted.insert("m.room.join_rules|");
            }
            if (auto const user = text_member(content, "join_authorised_via_users_server"); !user.empty())
            {
                wanted.insert("m.room.member|" + user);
                cosigner = server_of(user);
            }
        }
        auto auth_events = std::vector<std::string>{};
        for (auto const& key : wanted)
        {
            if (auto const entry = state_before.find(key); entry != state_before.end())
            {
                auth_events.push_back(entry->second);
            }
        }
        auto depth = std::int64_t{0};
        for (auto const& parent : prev)
        {
            depth = std::max(depth, m_history.at(parent).depth + 1);
        }
        depth = forced_depth.value_or(depth);
        // After the local server's own events, which carry the real time.
        m_clock = std::max(m_clock + 1, wall_clock_ms());
        auto pdu = object({
            {"type",             text(type)                              },
            {"room_id",          text(room)                              },
            {"sender",           text(sender)                            },
            {"content",          canonicaljson::Value{std::move(content)}},
            {"origin_server_ts", number(forced_time.value_or(m_clock))   },
            {"depth",            number(depth)                           },
            {"prev_events",      texts(prev)                             },
            {"auth_events",      texts(auth_events)                      }
        });
        if (state_key.has_value())
        {
            pdu.push_back(canonicaljson::make_member("state_key", text(*state_key)));
        }
        auto json = signed_by(server_of(sender), pdu);
        if (!cosigner.empty())
        {
            json = with_signature_of(json, signed_by(cosigner, std::move(pdu)));
        }
        auto event =
            RoomEvent{{}, std::move(json), type, state_key.value_or(""), sender, state_key.has_value(), prev, depth};
        event.id = federation::test::reference_hash_event_id(event.json, m_version);
        if (secret)
        {
            m_history.add(event);
        }
        else
        {
            add_to_room(event);
        }
        return event;
    }

    // `count` messages that no one sends to this server.
    auto miss_messages(int count) -> void
    {
        for (auto index = 0; index < count; ++index)
        {
            std::ignore = compose(dave, "m.room.message", std::nullopt, message("missed"), tips);
        }
    }

    // `origin` sends the event in a transaction. The status it then has here, or "not stored".
    auto send(std::string const& origin, RoomEvent const& event) -> std::string
    {
        send_json(origin, event.json);
        return status(event.id);
    }

    // `origin` sends PDUs, comma-separated, in one transaction.
    auto send_json(std::string const& origin, std::string const& pdus) -> void
    {
        auto const answered =
            federation(origin, "PUT", "/_matrix/federation/v1/send/t" + std::to_string(++m_transactions),
                       R"({"origin":")" + origin + R"(","origin_server_ts":1000,"pdus":[)" + pdus + "]}");
        INFO(answered.body);
        REQUIRE(answered.status == 200U);
    }

    // `sender` changes one state key `count` times, each change after the one before it, in transactions of 50.
    auto change_often(std::string const& sender, std::string const& type, std::string const& state_key, int count,
                      std::function<canonicaljson::Object(int)> const& content) -> void
    {
        auto pdus = std::string{};
        for (auto index = 1; index <= count; ++index)
        {
            auto const event = compose(sender, type, state_key, content(index), tips);
            pdus += (pdus.empty() ? "" : ",") + event.json;
            if (index % 50 == 0 || index == count)
            {
                send_json(server_of(sender), pdus);
                REQUIRE(status(event.id) == "accepted");
                pdus.clear();
            }
        }
    }

    [[nodiscard]] auto status(std::string const& event_id) -> std::string
    {
        return database::find_event_status(store(), event_id).value_or("not stored");
    }

    [[nodiscard]] auto current(std::string const& type, std::string const& state_key = {}) -> std::string
    {
        return database::find_current_state_event_id(store(), room, type, state_key).value_or("");
    }

    [[nodiscard]] auto is_current(RoomEvent const& event) -> bool
    {
        return current(event.type, event.state_key) == event.id;
    }

    [[nodiscard]] auto is_tip(RoomEvent const& event) -> bool
    {
        return store().forward_extremities.contains(room, event.id);
    }

    [[nodiscard]] auto rests_on_a_list(std::string const& event_id) -> bool
    {
        auto const group = database::find_event_state_group(store(), event_id);
        REQUIRE(group.has_value());
        UNSCOPED_INFO("group of " << event_id << ": " << *group);
        return homeserver::state_group_is_asserted(store(), *group);
    }

    // Whether the state after the event has the event itself.
    [[nodiscard]] auto is_in_its_own_state(RoomEvent const& event) -> bool
    {
        auto const group = database::find_event_state_group(store(), event.id);
        REQUIRE(group.has_value());
        auto const entries = database::read_state_group_full_state(store(), *group);
        REQUIRE(entries.has_value());
        return std::ranges::contains(*entries, event.id, &database::PersistentStateGroupStateEntry::event_id);
    }

    // Whether the administrator's client is shown the event by /sync, /messages, /event or /state.
    [[nodiscard]] auto is_shown(RoomEvent const& event) -> bool
    {
        // As an event of its own, not where another event names it.
        auto const quoted = "\"event_id\":\"" + event.id + "\"";
        return client("GET", "/_matrix/client/v3/sync?timeout=0").body.contains(quoted) ||
               client("GET", room_path() + "/messages?dir=b&limit=100").body.contains(quoted) ||
               client("GET", room_path() + "/event/" + core::percent_encode_path_component(event.id)).status == 200U ||
               client("GET", room_path() + "/state").body.contains(quoted);
    }

    // What a denied event may not do.
    auto check_without_effect(RoomEvent const& event) -> void
    {
        INFO(event.type << " of " << event.sender << " is " << status(event.id));
        CHECK_FALSE(is_current(event));
        CHECK_FALSE(is_tip(event));
        CHECK_FALSE(is_shown(event));
    }

    // A message of bob whose state the hostile server lists as `list`. This server cannot compute it: the message
    // follows another one that the hostile server never serves.
    auto message_on_list(StateMap const& list, std::optional<StateMap> const& known = std::nullopt,
                         bool secret = false) -> RoomEvent
    {
        auto const unserved = compose(bob, "m.room.message", std::nullopt, message("unserved"), tips, known, secret);
        withheld.insert(unserved.id);
        auto hidden = compose(bob, "m.room.message", std::nullopt, message("hidden"), {unserved.id}, known, secret);
        lie_about(hidden, list);
        return hidden;
    }

    // The hostile server sends a message of bob that this server can only place on `list`. The status of the message.
    auto strike(StateMap const& list) -> std::string
    {
        auto const hidden = message_on_list(list);
        auto const shown = compose(bob, "m.room.message", std::nullopt, message("struck"), {hidden.id});
        auto const result = send(hostile, shown);
        stop_lying();
        return result;
    }

    auto lie_about(RoomEvent const& event, StateMap const& list) -> void
    {
        auto const lock = std::scoped_lock{m_history_mutex};
        m_lies[event.id] = {event_ids_of(list), false};
    }

    auto stop_lying() -> void
    {
        auto const lock = std::scoped_lock{m_history_mutex};
        m_lies.clear();
    }

    auto join(std::string const& user) -> void
    {
        auto const server = server_of(user);
        auto answered = federation(server, "GET",
                                   "/_matrix/federation/v1/make_join/" + core::percent_encode_path_component(room) +
                                       "/" + core::percent_encode_path_component(user) + "?ver=" + m_version);
        INFO(answered.body);
        REQUIRE(answered.status == 200U);
        auto const json =
            signed_by(server, std::get<canonicaljson::Object>(member_of(parsed(answered.body), "event")->storage()));
        auto const id = federation::test::reference_hash_event_id(json, m_version);
        answered = federation(server, "PUT",
                              "/_matrix/federation/v2/send_join/" + core::percent_encode_path_component(room) + "/" +
                                  core::percent_encode_path_component(id),
                              json);
        INFO(answered.body);
        REQUIRE(answered.status == 200U);
        auto const stored = store().events.find(id);
        REQUIRE(stored != store().events.end());
        add_to_room({id, json, "m.room.member", user, user, true, stored->prev_event_ids,
                     static_cast<std::int64_t>(stored->depth)});
    }

    [[nodiscard]] auto client(std::string method, std::string target,
                              std::string body = {}) -> homeserver::LocalHttpResponse
    {
        auto request = homeserver::LocalHttpRequest{};
        request.method = std::move(method);
        request.target = std::move(target);
        request.body = std::move(body);
        request.access_token = m_token;
        request.remote_addr = "192.0.2.9";
        return homeserver::handle_client_server_request(m_server->runtime, request).response;
    }

    [[nodiscard]] auto room_path() const -> std::string
    {
        return "/_matrix/client/v3/rooms/" + core::percent_encode_path_component(room);
    }

    // The honest server receives every event this server creates.
    auto learn_local_events() -> void
    {
        auto created = std::vector<database::PersistentEvent>{};
        for (auto const& event : store().events)
        {
            if (event.room_id == room && server_of(event.sender_user_id) == local &&
                !m_history.contains(event.event_id))
            {
                created.push_back(event);
            }
        }
        std::ranges::stable_sort(created, {}, &database::PersistentEvent::depth);
        for (auto const& event : created)
        {
            auto const pdu = parsed(event.json);
            add_to_room({event.event_id, event.json, text_member(pdu, "type"), text_member(pdu, "state_key"),
                         event.sender_user_id, member_of(pdu, "state_key") != nullptr, event.prev_event_ids,
                         static_cast<std::int64_t>(event.depth)});
        }
    }

    std::string room{};
    // The honest server's forward extremities.
    std::vector<std::string> tips{};
    // The depth the sender of the next event writes, in place of the true one.
    std::optional<std::int64_t> forced_depth{};
    // The time the sender of the next event writes, in place of the true one.
    std::optional<std::int64_t> forced_time{};
    // The auth chain the hostile server gives with a false list.
    std::vector<std::string> false_auth_chain{};
    // Events the hostile server never serves.
    std::set<std::string> withheld{};

private:
    struct FalseList final
    {
        std::vector<std::string> event_ids{};
        // The event itself is served only once the list was asked for.
        bool served{false};
    };

    [[nodiscard]] static auto wall_clock_ms() -> std::int64_t
    {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::system_clock::now().time_since_epoch())
            .count();
    }

    auto start() -> void
    {
        m_server = std::make_unique<homeserver::ClientServerStartResult>(homeserver::start_client_server(m_config));
        INFO(m_server->reason);
        REQUIRE(m_server->started);
        homeserver::wire_federation_callbacks(runtime());
        for (auto const& [server, port] : {
                 std::pair{honest,  m_honest_peer->port() },
                 std::pair{hostile, m_hostile_peer->port()}
        })
        {
            auto const key = federation::test::keypair_from_seed(seed_of(server)).public_key;
            runtime().test_forced_outbound_resolution[server] = {
                "localhost", port, {"127.0.0.1"}, m_certificate.certificate_pem};
            REQUIRE(database::store_server_signing_key(
                store(), {server, peer_key_id, events::matrix_base64_from_bytes(key), 4'102'444'800'000U}));
            auto remote = federation::FederationRemoteRuntime{};
            remote.server_name = server;
            remote.signing_key = {server, peer_key_id, 4'102'444'800'000U, key};
            remote.discovery.server_name = server;
            // A request is accepted only from a server that discovery resolved to a public address.
            remote.discovery.resolved_host = server;
            remote.discovery.resolved_addresses = {server};
            remote.trust.reputation_score = 100U;
            runtime().federation.remotes.push_back(std::move(remote));
        }
    }

    [[nodiscard]] auto federation(std::string const& origin, std::string const& method, std::string const& target,
                                  std::string const& body = {}) -> homeserver::LocalHttpResponse
    {
        auto call = federation::OutboundCall{};
        call.transaction = federation::make_outbound_transaction(local, method, target, origin, body);
        call.key_id = peer_key_id;
        call.secret_key = federation::test::secret_key_buffer(federation::test::keypair_from_seed(seed_of(origin)));
        auto const outbound = federation::build_outbound_request(call);
        auto const authorization =
            std::ranges::find(outbound.headers, std::string{"Authorization"}, [](auto const& header) {
                return header.name;
            });
        REQUIRE(authorization != outbound.headers.end());
        auto request = homeserver::LocalHttpRequest{};
        request.method = method;
        request.target = target;
        request.body = body;
        request.access_token = authorization->value;
        request.remote_addr = origin;
        return homeserver::handle_federation_http_request(runtime(), request);
    }

    [[nodiscard]] auto signed_by(std::string const& server, canonicaljson::Object pdu) const -> std::string
    {
        std::erase_if(pdu, [](auto const& member) {
            return member.key == "hashes" || member.key == "signatures" || member.key == "unsigned" ||
                   member.key == "event_id";
        });
        return federation::test::make_signed_event_json(serialized(std::move(pdu)), server, peer_key_id,
                                                        seed_of(server), m_version);
    }

    // `json` with the signature `other`, the same event signed by another server, has.
    [[nodiscard]] static auto with_signature_of(std::string const& json, std::string const& other) -> std::string
    {
        auto pdu = parsed(json);
        auto signatures = std::get<canonicaljson::Object>(member_of(pdu, "signatures")->storage());
        auto const cosigned = parsed(other);
        std::ranges::copy(std::get<canonicaljson::Object>(member_of(cosigned, "signatures")->storage()),
                          std::back_inserter(signatures));
        std::erase_if(pdu, [](auto const& member) {
            return member.key == "signatures";
        });
        pdu.push_back(canonicaljson::make_member("signatures", canonicaljson::Value{std::move(signatures)}));
        return serialized(std::move(pdu));
    }

    auto add_to_room(RoomEvent const& event) -> void
    {
        auto const lock = std::scoped_lock{m_history_mutex};
        m_history.add(event);
        std::erase_if(tips, [&event](std::string const& tip) {
            return std::ranges::contains(event.prev, tip);
        });
        tips.push_back(event.id);
    }

    [[nodiscard]] auto answer_missing_events(std::string const& body, bool from_hostile) const -> std::string
    {
        auto const asked = parsed(body);
        auto const known = list_member(asked, "earliest_events");
        auto seen = std::set<std::string>{known.begin(), known.end()};
        auto queue = std::vector<std::string>{};
        for (auto const& id : list_member(asked, "latest_events"))
        {
            if (m_history.contains(id))
            {
                std::ranges::copy(m_history.at(id).prev, std::back_inserter(queue));
            }
        }
        auto found = std::string{};
        auto count = std::size_t{0U};
        // "limit" of the request; every server caps it, this one at the 20 that are asked for.
        for (auto next = std::size_t{0U}; next < queue.size() && count < 20U; ++next)
        {
            auto const id = queue[next];
            if (!seen.insert(id).second || (from_hostile && withheld.contains(id)))
            {
                continue;
            }
            found = m_history.at(id).json + (found.empty() ? "" : "," + found);
            ++count;
            std::ranges::copy(m_history.at(id).prev, std::back_inserter(queue));
        }
        return "{\"events\":[" + found + "]}";
    }

    [[nodiscard]] auto answer(std::string const& request, bool from_hostile) -> std::string
    {
        auto const lock = std::scoped_lock{m_history_mutex};
        auto const ok = [](std::string const& body) {
            return tests::tls_mock::json_http_response("200 OK", body);
        };
        auto const not_found = [] {
            return tests::tls_mock::json_http_response("404 Not Found", R"({"errcode":"M_NOT_FOUND"})");
        };
        auto const line = request.substr(0U, request.find(" HTTP/"));
        if (line.starts_with("POST /_matrix/federation/v1/get_missing_events/"))
        {
            return ok(from_hostile && !m_lies.empty()
                          ? std::string{R"({"events":[]})"}
                          : answer_missing_events(request.substr(request.find("\r\n\r\n") + 4U), from_hostile));
        }
        for (auto const& [id, event] : m_history.events())
        {
            auto const encoded = core::percent_encode_path_component(id);
            auto const lie = from_hostile ? m_lies.find(id) : m_lies.end();
            if (line == "GET /_matrix/federation/v1/event/" + encoded)
            {
                auto const refused =
                    (from_hostile && withheld.contains(id)) || (lie != m_lies.end() && !lie->second.served);
                return refused ? not_found()
                               : ok(R"({"origin":"peer","origin_server_ts":1,"pdus":[)" + event.json + "]}");
            }
            if (line.starts_with("GET /_matrix/federation/v1/state_ids/") && line.ends_with("event_id=" + encoded))
            {
                if (lie != m_lies.end())
                {
                    lie->second.served = true;
                    return ok(serialized(object({
                        {"pdu_ids",        texts(lie->second.event_ids)},
                        {"auth_chain_ids", texts(false_auth_chain)     }
                    })));
                }
                auto const listed = event_ids_of(m_history.before(event.prev));
                return ok(serialized(object({
                    {"pdu_ids",        texts(listed)                      },
                    {"auth_chain_ids", texts(m_history.auth_chain(listed))}
                })));
            }
        }
        return not_found();
    }

    std::string m_version;
    ScratchDirectory m_directory{};
    config::Config m_config;
    tests::tls_mock::TlsTestCertificate m_certificate{tests::tls_mock::write_test_tls_certificate("localhost")};
    homeserver::TlsServerContextResult m_tls{
        homeserver::make_tls_server_context(m_certificate.certificate_file, m_certificate.private_key_file)};
    // The peers answer from the history on threads of their own.
    std::recursive_mutex m_history_mutex{};
    RoomHistory m_history{};
    std::map<std::string, FalseList> m_lies{};
    std::unique_ptr<PeerEndpoint> m_honest_peer{};
    std::unique_ptr<PeerEndpoint> m_hostile_peer{};
    std::unique_ptr<homeserver::ClientServerStartResult> m_server{};
    std::string m_token{};
    int m_transactions{0};
    std::int64_t m_clock{0};
};

[[nodiscard]] auto every_version() -> std::string
{
    return GENERATE(std::string{"10"}, std::string{"11"}, std::string{"12"});
}

// Only what bob needs to write: the room's create event and his own membership.
[[nodiscard]] auto thin(StateMap const& state) -> StateMap
{
    auto result = StateMap{};
    for (auto const& key : {std::string{"m.room.create|"}, "m.room.member|" + bob})
    {
        result.emplace(key, state.at(key));
    }
    return result;
}

} // namespace

SCENARIO("A change by an administrator is not rejected for a state one server listed",
         "[pdu_ingestion][peer_state][security]")
{
    auto const version = every_version();
    GIVEN("a room whose newest administrator is missing from the state the hostile server lists, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        auto const old_state = fixture.state();
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {carol, 100}
        }));
        auto const list_is_thin = GENERATE(true, false);
        auto const restarted = GENERATE(false, true);
        INFO("thin list: " << list_is_thin << ", restart: " << restarted);
        REQUIRE(fixture.strike(list_is_thin ? thin(old_state) : old_state) == "accepted");
        REQUIRE(fixture.rests_on_a_list(fixture.tips.front()));
        if (restarted)
        {
            fixture.restart();
            REQUIRE(fixture.rests_on_a_list(fixture.tips.front()));
        }

        WHEN("she bans the attacker after his message")
        {
            auto const ban = fixture.compose(carol, "m.room.member", bob, membership("ban"), fixture.tips);
            auto const result = fixture.send(honest, ban);
            auto const next = fixture.compose(dave, "m.room.message", std::nullopt, message("next"), fixture.tips);

            THEN("the ban takes effect, and what follows it is accepted")
            {
                CHECK(result == "accepted");
                CHECK(fixture.is_current(ban));
                CHECK(fixture.send(honest, next) == "accepted");
                CHECK(fixture.is_shown(next));
            }
        }

        WHEN("she closes the room after his message")
        {
            auto const closed = fixture.compose(carol, "m.room.join_rules", "",
                                                object({
                                                    {"join_rule", text("invite")}
            }),
                                                fixture.tips);

            THEN("the rule takes effect")
            {
                CHECK(fixture.send(honest, closed) == "accepted");
                CHECK(fixture.is_current(closed));
            }
        }

        WHEN("she changes the power levels after his message")
        {
            auto const change = fixture.compose(carol, "m.room.power_levels", "",
                                                fixture.levels({
                                                    {carol, 100},
                                                    {dave,  50 }
            }),
                                                fixture.tips);

            THEN("the change takes effect")
            {
                CHECK(fixture.send(honest, change) == "accepted");
                CHECK(fixture.is_current(change));
            }
        }
    }
}

SCENARIO("No list is used for an event whose state can be computed", "[pdu_ingestion][peer_state][security]")
{
    auto const version = every_version();
    GIVEN("a message the hostile server withholds, on an event this server has, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        auto const old_state = fixture.state();
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {carol, 100}
        }));
        auto const levels = fixture.current("m.room.power_levels");
        auto const hidden = fixture.compose(bob, "m.room.message", std::nullopt, message("hidden"), fixture.tips);
        fixture.lie_about(hidden, thin(old_state));

        WHEN("it sends the next message and a false list")
        {
            auto const shown = fixture.compose(bob, "m.room.message", std::nullopt, message("struck"), {hidden.id});
            auto const result = fixture.send(hostile, shown);

            THEN("the message is placed on the state this server computes, and nothing is lost")
            {
                CHECK(result == "accepted");
                CHECK_FALSE(fixture.rests_on_a_list(shown.id));
                CHECK(fixture.current("m.room.power_levels") == levels);
                CHECK_FALSE(fixture.current("m.room.member", carol).empty());
                CHECK_FALSE(fixture.current("m.room.join_rules").empty());

                auto const ban = fixture.compose(carol, "m.room.member", bob, membership("ban"), fixture.tips);
                CHECK(fixture.send(honest, ban) == "accepted");
                CHECK(fixture.is_current(ban));
            }
        }
    }
}

SCENARIO("A change fetched from the hostile server is not rejected for the state it lists, and counts when it arrives",
         "[pdu_ingestion][peer_state][security]")
{
    auto const version = every_version();
    GIVEN("a change this server first learns of through a message of the hostile server, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        auto const old_state = fixture.state();
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {carol, 100}
        }));
        auto const list_is_thin = GENERATE(true, false);
        auto const is_ban = GENERATE(true, false);
        auto const after_a_gap = GENERATE(false, true);
        INFO("thin list: " << list_is_thin << ", ban: " << is_ban << ", an unknown event before it: " << after_a_gap);
        if (after_a_gap)
        {
            fixture.miss_messages(1);
        }
        auto const change = is_ban ? fixture.compose(carol, "m.room.member", bob, membership("ban"), fixture.tips)
                                   : fixture.compose(carol, "m.room.power_levels", "",
                                                     fixture.levels({
                                                         {carol, 100},
                                                         {dave,  50 }
        }),
                                                     fixture.tips);
        fixture.lie_about(change, list_is_thin ? thin(old_state) : old_state);
        auto known = fixture.state();
        known["m.room.member|" + bob] = old_state.at("m.room.member|" + bob);
        std::ignore = fixture.send(
            hostile, fixture.compose(bob, "m.room.message", std::nullopt, message("first"), {change.id}, known, true));
        fixture.stop_lying();

        THEN("it is held, not rejected")
        {
            CHECK(fixture.status(change.id) == "outlier");
            CHECK(fixture.rests_on_a_list(change.id) == after_a_gap);
        }

        WHEN("its own server delivers it")
        {
            auto const result = fixture.send(honest, change);

            THEN("it takes effect, once")
            {
                // A power-level change does not deny bob's message, which then puts it into effect before it arrives.
                CHECK(result == (is_ban ? "accepted" : "outlier"));
                CHECK(fixture.is_current(change));
                CHECK(fixture.is_shown(change));
                auto const next = fixture.compose(dave, "m.room.message", std::nullopt, message("next"), fixture.tips);
                CHECK(fixture.send(honest, next) == "accepted");
                CHECK(fixture.send(honest, change) == result);
                CHECK(fixture.is_current(change));
                CHECK_FALSE(fixture.is_tip(change));
            }
        }
    }
}

SCENARIO("A gap that is closed with a list of state teaches this server what it missed", "[pdu_ingestion][peer_state]")
{
    auto const version = every_version();
    auto const missed = GENERATE(19, 20, 21, 25);
    GIVEN("a gap with a topic, a ban and " + std::to_string(missed) + " messages, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        auto const old_state = fixture.state();
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {carol, 100}
        }));
        auto const attacked = GENERATE(false, true);
        INFO("after an attack: " << attacked);
        if (attacked)
        {
            REQUIRE(fixture.strike(old_state) == "accepted");
        }
        auto const topic = fixture.compose(carol, "m.room.topic", "",
                                           object({
                                               {"topic", text("missed")}
        }),
                                           fixture.tips);
        auto const ban = fixture.compose(carol, "m.room.member", bob, membership("ban"), fixture.tips);
        fixture.miss_messages(missed);

        WHEN("the next message arrives")
        {
            auto const next = fixture.compose(dave, "m.room.message", std::nullopt, message("next"), fixture.tips);
            auto const result = fixture.send(honest, next);

            THEN("it is accepted and the missed changes are current")
            {
                CHECK(result == "accepted");
                CHECK(fixture.is_current(topic));
                CHECK(fixture.is_current(ban));
            }
        }
    }
}

SCENARIO("A list that names an event rejected here only for the state before it can still be used",
         "[pdu_ingestion][peer_state]")
{
    auto const version = every_version();
    GIVEN("a genuine ban that an earlier release rejected for a listed state, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {carol, 100}
        }));
        auto const old_state = fixture.state();
        REQUIRE(fixture.strike(old_state) == "accepted");
        auto const ban = fixture.compose(carol, "m.room.member", bob, membership("ban"), fixture.tips);
        // As that release left it: stored `rejected`, placed on the state before it, no tip and not current.
        REQUIRE(fixture.send(honest, ban) == "accepted");
        auto const parent_group = database::find_event_state_group(fixture.store(), ban.prev.front());
        REQUIRE(parent_group.has_value());
        REQUIRE(database::set_event_state_group(fixture.store(), ban.id, *parent_group));
        REQUIRE(database::set_event_status(fixture.store(), ban.id, "rejected"));
        fixture.miss_messages(25);

        WHEN("the next message closes the gap with a list that names the ban")
        {
            auto const next = fixture.compose(dave, "m.room.message", std::nullopt, message("next"), fixture.tips);
            auto const result = fixture.send(honest, next);

            THEN("the list is used and the ban is no longer rejected")
            {
                CHECK(result == "accepted");
                CHECK(fixture.status(ban.id) == "soft_failed");
                CHECK(fixture.is_current(ban));
            }
        }
    }

    GIVEN("a ban that fails against its own auth_events, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        auto const forged =
            fixture.compose(bob, "m.room.member", dave, membership("ban"), fixture.tips, std::nullopt, true);
        REQUIRE(fixture.send(hostile, forged) == "rejected");

        WHEN("the hostile server lists it as state")
        {
            auto list = fixture.state();
            list["m.room.member|" + dave] = forged.id;
            auto const result = fixture.strike(list);

            THEN("the list is refused")
            {
                CHECK(result == "not stored");
                CHECK(fixture.status(forged.id) == "rejected");
                fixture.check_without_effect(forged);
            }
        }
    }
}

SCENARIO("A genuine ban by a moderator who has been demoted since is soft failed, never rejected",
         "[pdu_ingestion][peer_state]")
{
    auto const version = every_version();
    GIVEN("a ban behind a gap whose sender this server knows to be demoted, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        auto const old_state = fixture.state();
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {carol, 90}
        }));
        auto const attacked = GENERATE(false, true);
        INFO("the hostile server lists the state at the ban: " << attacked);
        fixture.miss_messages(25);
        auto const ban = fixture.compose(carol, "m.room.member", bob, membership("ban"), fixture.tips);
        fixture.set_state("m.room.power_levels", fixture.levels({}));

        WHEN("the ban arrives")
        {
            if (attacked)
            {
                fixture.lie_about(ban, thin(old_state));
                auto known = fixture.state();
                known["m.room.member|" + bob] = old_state.at("m.room.member|" + bob);
                std::ignore = fixture.send(hostile, fixture.compose(bob, "m.room.message", std::nullopt,
                                                                    message("first"), {ban.id}, known, true));
                fixture.stop_lying();
            }
            auto const result = fixture.send(honest, ban);

            THEN("it is soft failed and has no effect")
            {
                CHECK(result == "soft_failed");
                fixture.check_without_effect(ban);
            }
        }
    }
}

SCENARIO("A user banned in a gap by a moderator who lost his power in it stays silent", "[pdu_ingestion][peer_state]")
{
    auto const version = every_version();
    GIVEN("a gap in which the moderator banned bob and was then demoted, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {carol, 100},
                                                     {dave,  50 }
        }));
        auto const joined = fixture.state().at("m.room.member|" + bob);
        std::ignore = fixture.compose(dave, "m.room.member", bob, membership("ban"), fixture.tips);
        std::ignore = fixture.compose(carol, "m.room.power_levels", "",
                                      fixture.levels({
                                          {carol, 100}
        }),
                                      fixture.tips);
        fixture.miss_messages(25);
        auto const tip = fixture.compose(carol, "m.room.message", std::nullopt, message("now"), fixture.tips);
        REQUIRE(fixture.send(honest, tip) == "accepted");

        WHEN("bob writes after it, citing his old join")
        {
            auto known = fixture.state();
            known["m.room.member|" + bob] = joined;
            auto const text_of_bob =
                fixture.compose(bob, "m.room.message", std::nullopt, message("banned"), {tip.id}, known, true);
            auto const result = fixture.send(hostile, text_of_bob);

            THEN("his message has no effect")
            {
                CHECK(result == "soft_failed");
                fixture.check_without_effect(text_of_bob);
            }
        }
    }
}

SCENARIO("A member who joined in a gap before the room became invite-only is never rejected",
         "[pdu_ingestion][peer_state]")
{
    auto const version = every_version();
    GIVEN("a gap with a join and then an invite-only join rule, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {carol, 100}
        }));
        std::ignore = fixture.compose(zoe, "m.room.member", zoe, membership("join"), fixture.tips);
        std::ignore = fixture.compose(carol, "m.room.join_rules", "",
                                      object({
                                          {"join_rule", text("invite")}
        }),
                                      fixture.tips);
        fixture.miss_messages(25);
        REQUIRE(fixture.send(honest, fixture.compose(dave, "m.room.message", std::nullopt, message("now"),
                                                     fixture.tips)) == "accepted");
        auto const restarted = GENERATE(false, true);
        INFO("restart: " << restarted);
        if (restarted)
        {
            fixture.restart();
        }

        WHEN("she writes, alone, on two parents, and after a local message")
        {
            auto const alone = fixture.compose(zoe, "m.room.message", std::nullopt, message("one"), fixture.tips);
            auto const first = fixture.send(honest, alone);
            auto const base = fixture.tips;
            auto const left = fixture.compose(carol, "m.room.message", std::nullopt, message("left"), base);
            auto const right = fixture.compose(dave, "m.room.message", std::nullopt, message("right"), base);
            std::ignore = fixture.send(honest, left);
            std::ignore = fixture.send(honest, right);
            auto const second = fixture.send(
                honest, fixture.compose(zoe, "m.room.message", std::nullopt, message("two"), {left.id, right.id}));
            fixture.say_locally("local");
            auto const third = fixture.send(
                honest, fixture.compose(zoe, "m.room.message", std::nullopt, message("three"), fixture.tips));

            THEN("none of her messages is rejected")
            {
                // They are soft failed: her join is not allowed by the current, invite-only state (see ADR-0918).
                CHECK(first == "soft_failed");
                CHECK(second == "soft_failed");
                CHECK(third == "soft_failed");
            }
        }
    }
}

SCENARIO("A change with several parents is accepted when they rest on a listed state", "[pdu_ingestion][peer_state]")
{
    auto const version = every_version();
    GIVEN("two parallel messages after an attack with an old list, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        auto const old_state = fixture.state();
        auto const old_tips = fixture.tips;
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {carol, 100}
        }));
        REQUIRE(fixture.strike(old_state) == "accepted");
        auto const base = fixture.tips;
        auto const left = fixture.compose(dave, "m.room.message", std::nullopt, message("left"), base);
        // On an old event that every server holds: its state was computed here.
        auto const right = fixture.compose(dave, "m.room.message", std::nullopt, message("right"), old_tips);
        REQUIRE(fixture.send(honest, left) == "accepted");
        REQUIRE(fixture.send(honest, right) == "accepted");
        REQUIRE(fixture.rests_on_a_list(left.id));
        REQUIRE_FALSE(fixture.rests_on_a_list(right.id));

        WHEN("the administrator bans bob on both of them")
        {
            auto const ban =
                fixture.compose(carol, "m.room.member", bob, membership("ban"), {left.id, right.id}, fixture.state());

            THEN("the ban takes effect")
            {
                CHECK(fixture.send(honest, ban) == "accepted");
                CHECK(fixture.is_current(ban));
                CHECK(fixture.rests_on_a_list(ban.id));
            }
        }
    }
}

SCENARIO("A state that rests on a list gives no power to an event that had none",
         "[pdu_ingestion][peer_state][security]")
{
    auto const version = every_version();
    GIVEN("a room whose newest state rests on an old list, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        auto const public_tips = fixture.tips;
        auto const public_state = fixture.state();
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {carol, 100}
        }));
        auto const old_state = fixture.state();
        // An administrator can take this power only from herself.
        REQUIRE(fixture.send(honest, fixture.compose(carol, "m.room.power_levels", "", fixture.levels({}),
                                                     fixture.tips)) == "accepted");
        auto const list_is_thin = GENERATE(true, false);
        INFO("thin list: " << list_is_thin);

        WHEN("users without power ban and take power on it")
        {
            REQUIRE(fixture.strike(list_is_thin ? thin(old_state) : old_state) == "accepted");
            auto const true_state = fixture.state();
            auto const ban =
                fixture.compose(bob, "m.room.member", dave, membership("ban"), fixture.tips, true_state, true);
            auto const levels = fixture.compose(bob, "m.room.power_levels", "",
                                                fixture.levels({
                                                    {bob, 100}
            }),
                                                fixture.tips, true_state, true);

            THEN("both are rejected, by their own auth events, and have no effect")
            {
                CHECK(fixture.send(hostile, ban) == "rejected");
                CHECK(fixture.send(hostile, levels) == "rejected");
                fixture.check_without_effect(ban);
                fixture.check_without_effect(levels);
            }
        }

        WHEN("a former administrator cites the power levels of her time")
        {
            REQUIRE(fixture.strike(list_is_thin ? thin(old_state) : old_state) == "accepted");
            auto const ban =
                fixture.compose(carol, "m.room.member", dave, membership("ban"), fixture.tips, old_state, true);
            auto const levels = fixture.compose(carol, "m.room.power_levels", "",
                                                fixture.levels({
                                                    {carol, 100},
                                                    {bob,   100}
            }),
                                                fixture.tips, old_state, true);
            CHECK(fixture.send(honest, ban) == "soft_failed");
            CHECK(fixture.send(honest, levels) == "soft_failed");

            THEN("neither has an effect, at once or after the next honest event")
            {
                fixture.check_without_effect(ban);
                fixture.check_without_effect(levels);
                // Denied on the thin list, they have the after-state of a rejected event.
                CHECK(fixture.is_in_its_own_state(ban) != list_is_thin);
                std::ignore = fixture.send(
                    honest, fixture.compose(dave, "m.room.message", std::nullopt, message("next"), fixture.tips));
                fixture.say_locally("local");
                fixture.check_without_effect(ban);
                fixture.check_without_effect(levels);
            }
        }

        WHEN("a banned user writes and joins again on a list without the ban")
        {
            auto const answered = fixture.client("POST", fixture.room_path() + "/ban", R"({"user_id":")" + bob + "\"}");
            REQUIRE(answered.status == 200U);
            fixture.learn_local_events();
            auto const banned = fixture.current("m.room.member", bob);
            auto const list = list_is_thin ? thin(old_state) : old_state;
            auto known = fixture.state();
            known["m.room.member|" + bob] = old_state.at("m.room.member|" + bob);
            auto const hidden = fixture.message_on_list(list, known, true);
            auto const shown =
                fixture.compose(bob, "m.room.message", std::nullopt, message("struck"), {hidden.id}, known, true);
            auto const rejoin =
                fixture.compose(bob, "m.room.member", bob, membership("join"), {hidden.id}, known, true);

            THEN("neither has an effect and the ban stays")
            {
                CHECK(fixture.send(hostile, shown) == "soft_failed");
                CHECK(fixture.send(hostile, rejoin) == "soft_failed");
                fixture.check_without_effect(shown);
                fixture.check_without_effect(rejoin);
                CHECK(fixture.current("m.room.member", bob) == banned);
            }
        }

        WHEN("a new user joins on an old event, or behind a list, after the room became invite-only")
        {
            fixture.set_state("m.room.join_rules", object({
                                                       {"join_rule", text("invite")}
            }));
            auto const on_old_event =
                fixture.compose(mallory, "m.room.member", mallory, membership("join"), public_tips, public_state, true);
            CHECK(fixture.send(hostile, on_old_event) == "soft_failed");
            auto list = list_is_thin ? thin(old_state) : old_state;
            list["m.room.join_rules|"] = public_state.at("m.room.join_rules|");
            auto const hidden = fixture.message_on_list(list, std::nullopt, true);
            auto const behind_list =
                fixture.compose(mallory, "m.room.member", mallory, membership("join"), {hidden.id}, public_state, true);

            THEN("neither has an effect")
            {
                CHECK(fixture.send(hostile, behind_list) == "soft_failed");
                fixture.check_without_effect(on_old_event);
                fixture.check_without_effect(behind_list);
                CHECK(fixture.current("m.room.member", mallory).empty());
            }
        }
    }
}

SCENARIO("The mark of a listed state is on disk and in every state derived from it",
         "[pdu_ingestion][peer_state][database]")
{
    GIVEN("a room that never needed a list")
    {
        auto fixture = PeerStateFixture{"10"};
        fixture.say_locally("one");
        std::ignore =
            fixture.send(honest, fixture.compose(dave, "m.room.message", std::nullopt, message("two"), fixture.tips));

        THEN("no state group of it is marked")
        {
            CHECK(std::ranges::none_of(fixture.store().state_groups, [](auto const& group) {
                return group.state_group_id.starts_with("sa:");
            }));
        }
    }

    GIVEN("a room whose newest event rests on a list that names the state this server has")
    {
        auto fixture = PeerStateFixture{"10"};
        REQUIRE(fixture.strike(fixture.state()) == "accepted");

        WHEN("messages and a state change follow it, here and remotely")
        {
            fixture.say_locally("one");
            auto const local_message = fixture.tips.front();
            auto const change = fixture.set_state("m.room.topic", object({
                                                                      {"topic", text("t")}
            }));
            auto const remote_message =
                fixture.compose(dave, "m.room.message", std::nullopt, message("two"), fixture.tips);
            REQUIRE(fixture.send(honest, remote_message) == "accepted");

            THEN("each of them is marked, before and after a restart")
            {
                for (auto const& id : {local_message, change, remote_message.id})
                {
                    CHECK(fixture.rests_on_a_list(id));
                }
                fixture.restart();
                for (auto const& id : {local_message, change, remote_message.id})
                {
                    CHECK(fixture.rests_on_a_list(id));
                }
            }
        }
    }
}

SCENARIO("The mark of a listed state is read back from PostgreSQL",
         "[pdu_ingestion][peer_state][database][postgresql][integration]")
{
    GIVEN("a live PostgreSQL URI")
    {
        auto const* uri = std::getenv("MEROVINGIAN_TEST_POSTGRESQL_URI");
        if (uri == nullptr || std::string_view{uri}.empty())
        {
            SUCCEED("skipped: MEROVINGIAN_TEST_POSTGRESQL_URI is not set");
            return;
        }
        auto const scratch = tests::ScratchPostgresqlDatabase{uri};
        REQUIRE(scratch.created());
        auto fixture = PeerStateFixture{"12", scratch.conninfo()};
        auto const old_state = fixture.state();
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {carol, 100}
        }));

        WHEN("the server restarts between the list and a change by the administrator it lacks")
        {
            REQUIRE(fixture.strike(old_state) == "accepted");
            fixture.restart();
            auto const ban = fixture.compose(carol, "m.room.member", bob, membership("ban"), fixture.tips);

            THEN("the change takes effect")
            {
                CHECK(fixture.rests_on_a_list(fixture.store().events.find(ban.prev.front())->event_id));
                CHECK(fixture.send(honest, ban) == "accepted");
                CHECK(fixture.is_current(ban));
            }
        }
    }
}

SCENARIO("An event held as an outlier is judged when its own server delivers it",
         "[pdu_ingestion][peer_state][outlier]")
{
    auto const version = every_version();
    GIVEN("a topic fetched because an event of another server names it, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {carol, 100}
        }));
        auto const topic = fixture.compose(carol, "m.room.topic", "",
                                           object({
                                               {"topic", text("new")}
        }),
                                           fixture.tips);
        auto const cites = [&](std::string const& sender, StateMap const& known) {
            return fixture.compose(sender, "m.room.message", std::nullopt, message("cites"), {topic.id}, known, true);
        };

        WHEN("the event that names it has no effect, and then another server and its own server deliver it")
        {
            auto known = fixture.state();
            known["m.room.member|" + mallory] = known.at("m.room.member|" + bob);
            auto const citing = cites(mallory, known);
            REQUIRE(fixture.send(hostile, citing) == "rejected");
            REQUIRE(fixture.status(topic.id) == "outlier");
            auto const from_another = fixture.send(hostile, topic);
            auto const current_after_another = fixture.is_current(topic);
            auto const from_its_own = fixture.send(honest, topic);

            THEN("only the delivery by its own server puts it into effect")
            {
                CHECK(from_another == "outlier");
                CHECK_FALSE(current_after_another);
                CHECK(from_its_own == "accepted");
                CHECK(fixture.is_current(topic));
                CHECK(fixture.is_tip(topic));
                CHECK(fixture.client("GET", "/_matrix/client/v3/sync?timeout=0").body.contains(topic.id));
            }
        }

        WHEN("the event that names it is accepted, and then its own server delivers it")
        {
            auto const citing = cites(bob, fixture.state());
            REQUIRE(fixture.send(hostile, citing) == "accepted");
            REQUIRE(fixture.status(topic.id) == "outlier");
            auto const result = fixture.send(honest, topic);

            THEN("the topic stays in effect and the event that builds on it stays the tip")
            {
                // It is in effect already, so there is nothing left to decide.
                CHECK(result == "outlier");
                CHECK(fixture.is_current(topic));
                CHECK(fixture.is_shown(topic));
                CHECK(fixture.is_tip(citing));
                CHECK_FALSE(fixture.is_tip(topic));
            }
        }

        WHEN("its own server delivers it while the history before it cannot be fetched")
        {
            fixture.miss_messages(1);
            auto const lost = fixture.tips.front();
            auto const later = fixture.compose(carol, "m.room.topic", "",
                                               object({
                                                   {"topic", text("later")}
            }),
                                               fixture.tips);
            // Held without a state: the hostile server serves it as an auth event is served, not what is before it.
            fixture.withheld = {lost, topic.id};
            auto known = fixture.state();
            auto const citing =
                fixture.compose(bob, "m.room.message", std::nullopt, message("cites"), {later.id}, known, true);
            std::ignore = fixture.send(hostile, citing);
            auto const retained_before = fixture.store().deferred_pdus.size();

            THEN("nothing is stored for it that a later delivery could not complete")
            {
                CHECK(retained_before <= 1U);
                CHECK(fixture.send(honest, later) == "accepted");
                CHECK(fixture.is_current(later));
            }
        }
    }
}

SCENARIO("A forged depth does not open a room again", "[pdu_ingestion][peer_state][security]")
{
    auto const version = every_version();
    GIVEN("a public room closed after a message with depth 0, and a member kicked from it, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        auto const old_state = fixture.state();
        fixture.forced_depth = 0;
        auto const low = fixture.compose(bob, "m.room.message", std::nullopt, message("low"), fixture.tips);
        fixture.forced_depth.reset();
        REQUIRE(fixture.send(hostile, low) == "accepted");
        auto const closed = fixture.set_state("m.room.join_rules", object({
                                                                       {"join_rule", text("invite")}
        }));
        REQUIRE(fixture.client("POST", fixture.room_path() + "/kick", R"({"user_id":")" + bob + "\"}").status == 200U);
        fixture.learn_local_events();
        auto known = fixture.state();
        auto const list_is_true = GENERATE(true, false);
        INFO("true list: " << list_is_true);
        auto const hidden = fixture.message_on_list(list_is_true ? known : old_state, old_state, true);
        known["m.room.join_rules|"] = old_state.at("m.room.join_rules|");

        WHEN("he joins on the old rule and speaks")
        {
            auto const join = fixture.compose(bob, "m.room.member", bob, membership("join"), {hidden.id}, known, true);
            auto const joined = fixture.send(hostile, join);
            known["m.room.member|" + bob] = join.id;
            auto const said =
                fixture.compose(bob, "m.room.message", std::nullopt, message("back"), {join.id}, known, true);
            auto const spoken = fixture.send(hostile, said);
            fixture.say_locally("next");
            auto const again =
                fixture.compose(bob, "m.room.message", std::nullopt, message("again"), {said.id}, known, true);
            auto const spoken_again = fixture.send(hostile, again);

            THEN("neither has an effect")
            {
                CHECK(joined == "soft_failed");
                CHECK(spoken == "soft_failed");
                CHECK(spoken_again == "soft_failed");
                fixture.check_without_effect(join);
                fixture.check_without_effect(said);
                fixture.check_without_effect(again);
                CHECK(fixture.current("m.room.join_rules") == closed);
            }
        }

        WHEN("a stranger joins on the old rule and speaks")
        {
            known.erase("m.room.member|" + mallory);
            auto const join =
                fixture.compose(mallory, "m.room.member", mallory, membership("join"), {hidden.id}, known, true);
            auto const joined = fixture.send(hostile, join);
            known["m.room.member|" + mallory] = join.id;
            auto const said =
                fixture.compose(mallory, "m.room.message", std::nullopt, message("hello"), {join.id}, known, true);
            auto const spoken = fixture.send(hostile, said);

            THEN("neither has an effect")
            {
                CHECK(joined == "soft_failed");
                CHECK(spoken == "soft_failed");
                fixture.check_without_effect(join);
                fixture.check_without_effect(said);
                CHECK(fixture.current("m.room.join_rules") == closed);
            }
        }
    }
}

SCENARIO("A ban takes effect although the banned user built on it with a list that leaves it out",
         "[pdu_ingestion][peer_state][outlier][security]")
{
    auto const version = every_version();
    GIVEN("a ban fetched for a message of the banned user, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {carol, 100}
        }));
        auto const before = fixture.state();
        // The hostile server does not send it: his later messages build on it.
        auto const gap = fixture.compose(bob, "m.room.message", std::nullopt, message("gap"), fixture.tips);
        fixture.withheld.insert(gap.id);
        auto const ban = fixture.compose(carol, "m.room.member", bob, membership("ban"), fixture.tips);
        auto const unserved =
            fixture.compose(bob, "m.room.message", std::nullopt, message("unserved"), {ban.id}, before, true);
        fixture.lie_about(unserved, before);
        fixture.false_auth_chain = {ban.id};
        auto const shown =
            fixture.compose(bob, "m.room.message", std::nullopt, message("shown"), {unserved.id}, before, true);
        REQUIRE(fixture.send(hostile, shown) == "accepted");
        REQUIRE(fixture.status(ban.id) == "outlier");
        fixture.stop_lying();

        WHEN("its own server delivers it, and he speaks again")
        {
            auto const result = fixture.send(honest, ban);
            auto const was_tip = fixture.is_tip(ban);
            auto const later =
                fixture.compose(bob, "m.room.message", std::nullopt, message("later"), {gap.id}, before, true);
            auto const spoken = fixture.send(hostile, later);
            auto const next = fixture.compose(dave, "m.room.message", std::nullopt, message("next"), fixture.tips);

            THEN("it is in effect")
            {
                CHECK(result == "accepted");
                CHECK(was_tip);
                CHECK(fixture.is_current(ban));
                CHECK(spoken == "soft_failed");
                fixture.check_without_effect(later);
                CHECK(fixture.send(honest, next) == "accepted");
                CHECK(fixture.is_current(ban));
            }
        }
    }
}

SCENARIO("A lifted ban does not come back when its server sends it again",
         "[pdu_ingestion][peer_state][outlier][security]")
{
    auto const version = every_version();
    GIVEN("a ban this server missed, which was lifted before he joined again, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {carol, 100}
        }));
        auto const ban = fixture.compose(carol, "m.room.member", bob, membership("ban"), fixture.tips);
        auto const lifted = fixture.compose(carol, "m.room.member", bob, membership("leave"), fixture.tips);
        auto const joined = fixture.compose(bob, "m.room.member", bob, membership("join"), fixture.tips);

        WHEN("the missing events were fetched and their state computed")
        {
            REQUIRE(fixture.send(hostile, joined) == "accepted");
            REQUIRE(fixture.status(ban.id) == "outlier");
            REQUIRE_FALSE(fixture.rests_on_a_list(joined.id));
            auto const result = fixture.send(honest, ban);

            THEN("the room builds on the ban already, so it is no tip")
            {
                CHECK(result != "rejected");
                CHECK_FALSE(fixture.is_tip(ban));
                CHECK(fixture.is_tip(joined));
                CHECK(fixture.is_current(joined));
            }
        }

        WHEN("what followed it is known from a list only")
        {
            auto const now = fixture.state();
            auto const unserved =
                fixture.compose(bob, "m.room.message", std::nullopt, message("unserved"), {joined.id});
            fixture.withheld.insert(unserved.id);
            auto const hidden = fixture.compose(bob, "m.room.message", std::nullopt, message("hidden"), {unserved.id});
            fixture.lie_about(hidden, now);
            fixture.false_auth_chain = {ban.id, lifted.id};
            auto const shown = fixture.compose(bob, "m.room.message", std::nullopt, message("shown"), {hidden.id});
            REQUIRE(fixture.send(hostile, shown) == "accepted");
            fixture.stop_lying();
            REQUIRE(fixture.rests_on_a_list(shown.id));
            REQUIRE(fixture.status(ban.id) == "outlier");
            REQUIRE(fixture.is_current(joined));
            auto const result = fixture.send(honest, ban);

            THEN("the state is resolved to his membership, and he can speak")
            {
                CHECK(result != "rejected");
                CHECK(fixture.is_current(joined));
                auto const next = fixture.compose(bob, "m.room.message", std::nullopt, message("next"), fixture.tips);
                CHECK(fixture.send(hostile, next) == "accepted");
                CHECK(fixture.is_shown(next));
                CHECK(fixture.is_current(joined));
            }
        }
    }
}

SCENARIO("A ban by an administrator promoted in a gap is accepted when an honest list names the promotion",
         "[pdu_ingestion][peer_state]")
{
    auto const version = every_version();
    GIVEN("a promotion among more missed events than can be fetched one by one, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        // Made by a user of the honest server, so that this server does not know it.
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {dave, 100}
        }));
        fixture.miss_messages(5);
        std::ignore = fixture.compose(dave, "m.room.power_levels", "",
                                      fixture.levels({
                                          {dave,  100},
                                          {carol, 100}
        }),
                                      fixture.tips);
        fixture.miss_messages(25);

        WHEN("her ban is the first event that arrives")
        {
            auto const ban = fixture.compose(carol, "m.room.member", bob, membership("ban"), fixture.tips);
            auto const result = fixture.send(honest, ban);

            THEN("it is in effect, although the state this server held does not allow it")
            {
                CHECK(fixture.rests_on_a_list(ban.id));
                CHECK(result == "accepted");
                CHECK(fixture.is_current(ban));
                CHECK(fixture.is_shown(ban));
            }
        }
    }
}

SCENARIO("A change delivered late does not undo a later one that a list named", "[pdu_ingestion][peer_state][security]")
{
    auto const version = every_version();
    GIVEN("a list that names the later of two changes by one administrator, but not her membership, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {carol, 100}
        }));
        auto const list_is_later = [&](RoomEvent const& earlier, RoomEvent const& later) {
            auto list = thin(fixture.state());
            list["m.room.power_levels|"] = fixture.state().at("m.room.power_levels|");
            list[later.type + "|"] = later.id;
            fixture.false_auth_chain = {earlier.id};
            return list;
        };
        auto const true_state = fixture.state();
        auto const unserved = fixture.compose(bob, "m.room.message", std::nullopt, message("unserved"), fixture.tips);
        fixture.withheld.insert(unserved.id);
        auto const hidden = fixture.compose(bob, "m.room.message", std::nullopt, message("hidden"), {unserved.id});
        auto const shown = fixture.compose(bob, "m.room.message", std::nullopt, message("shown"), {hidden.id});

        WHEN("they are power levels: she raised dave and then lowered him again")
        {
            auto const raised = fixture.compose(carol, "m.room.power_levels", "",
                                                fixture.levels({
                                                    {carol, 100},
                                                    {dave,  50 }
            }),
                                                {shown.id});
            auto const lowered = fixture.compose(carol, "m.room.power_levels", "",
                                                 fixture.levels({
                                                     {carol, 100}
            }),
                                                 {raised.id});
            fixture.lie_about(hidden, list_is_later(raised, lowered));
            REQUIRE(fixture.send(hostile, shown) == "accepted");
            REQUIRE(fixture.is_current(lowered));
            fixture.stop_lying();
            auto const result = fixture.send(honest, raised);

            THEN("dave stays lowered")
            {
                CHECK(result == "soft_failed");
                fixture.check_without_effect(raised);
                CHECK(fixture.is_current(lowered));
                CHECK(fixture.send(honest, lowered) != "rejected");
                CHECK(fixture.is_current(lowered));
            }
        }

        WHEN("they are join rules, of which none tells which came first")
        {
            auto const rule = [&](std::string const& value, std::string const& after) {
                return fixture.compose(carol, "m.room.join_rules", "",
                                       object({
                                           {"join_rule", text(value)}
                }),
                                       {after});
            };
            auto const knock = rule("knock", shown.id);
            auto const closed = rule("invite", knock.id);
            fixture.lie_about(hidden, list_is_later(knock, closed));
            REQUIRE(fixture.send(hostile, shown) == "accepted");
            REQUIRE(fixture.is_current(closed));
            fixture.stop_lying();
            auto const result = fixture.send(honest, knock);

            THEN("the room stays closed")
            {
                CHECK(result == "soft_failed");
                fixture.check_without_effect(knock);
                CHECK(fixture.is_current(closed));
            }
        }
    }
}

SCENARIO("A damaged copy of an outlier is not its delivery", "[pdu_ingestion][peer_state][outlier][security]")
{
    auto const version = every_version();
    GIVEN("a ban with a reason that is held as an outlier, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {carol, 100}
        }));
        auto const old_state = fixture.state();
        auto const ban = fixture.compose(carol, "m.room.member", bob,
                                         object({
                                             {"membership", text("ban")      },
                                             {"reason",     text("spam-here")}
        }),
                                         fixture.tips);
        auto known = fixture.state();
        known["m.room.member|" + bob] = old_state.at("m.room.member|" + bob);
        std::ignore = fixture.send(
            hostile, fixture.compose(bob, "m.room.message", std::nullopt, message("cites"), {ban.id}, known, true));
        REQUIRE(fixture.status(ban.id) == "outlier");
        REQUIRE_FALSE(fixture.is_current(ban));

        WHEN("its own server delivers it with another reason, and then as it is")
        {
            auto damaged = ban.json;
            damaged.replace(damaged.find("spam-here"), 9U, "something");
            fixture.send_json(honest, damaged);
            auto const after_damaged = fixture.status(ban.id);
            auto const current_after_damaged = fixture.is_current(ban);

            THEN("only the second is judged")
            {
                CHECK(after_damaged == "outlier");
                CHECK_FALSE(current_after_damaged);
                CHECK(fixture.send(honest, ban) == "accepted");
                CHECK(fixture.is_current(ban));
                CHECK(fixture.store().events.find(ban.id)->json.contains("spam-here"));
            }
        }
    }
}

SCENARIO("A ban takes effect under a false list however long its auth chain is",
         "[pdu_ingestion][peer_state][security]")
{
    GIVEN("a promotion of carol that the hostile server leaves out of its list")
    {
        auto fixture = PeerStateFixture{"11"};
        auto const old_state = fixture.state();
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {carol, 100}
        }));

        WHEN("she changed her profile 1,005 times")
        {
            fixture.change_often(carol, "m.room.member", carol, 1005, [](int index) {
                return object({
                    {"membership",  text("join")               },
                    {"displayname", text(std::to_string(index))}
                });
            });
            REQUIRE(fixture.strike(old_state) == "accepted");
            auto const ban = fixture.compose(carol, "m.room.member", bob, membership("ban"), fixture.tips);

            THEN("her ban takes effect")
            {
                CHECK(fixture.send(honest, ban) == "accepted");
                CHECK(fixture.is_current(ban));
            }
        }

        WHEN("she changed the power levels 100 times, 40,000 bytes each")
        {
            fixture.change_often(carol, "m.room.power_levels", "", 100, [&fixture](int index) {
                auto content = fixture.levels({
                    {carol, 100}
                });
                content.push_back(canonicaljson::make_member("org.example.pad",
                                                             text(std::to_string(index) + std::string(40'000U, 'x'))));
                return content;
            });
            REQUIRE(fixture.strike(old_state) == "accepted");
            auto const ban = fixture.compose(carol, "m.room.member", bob, membership("ban"), fixture.tips);

            THEN("her ban takes effect")
            {
                CHECK(fixture.send(honest, ban) == "accepted");
                CHECK(fixture.is_current(ban));
            }
        }
    }
}

SCENARIO("What a denied message costs does not grow with the history of its sender",
         "[pdu_ingestion][peer_state][security]")
{
    GIVEN("a banned user with 200 profile changes, whose server lists an old state")
    {
        auto fixture = PeerStateFixture{"11"};
        auto const old_state = fixture.state();
        fixture.change_often(bob, "m.room.member", bob, 200, [](int index) {
            return object({
                {"membership",  text("join")               },
                {"displayname", text(std::to_string(index))}
            });
        });
        auto const known = fixture.state();
        auto const hidden = fixture.message_on_list(old_state, known, true);
        REQUIRE(fixture.client("POST", fixture.room_path() + "/ban", R"({"user_id":")" + bob + "\"}").status == 200U);
        fixture.learn_local_events();
        auto const say = [&](std::string const& body) {
            return fixture.send(
                hostile, fixture.compose(bob, "m.room.message", std::nullopt, message(body), {hidden.id}, known, true));
        };
        std::ignore = say("first");

        WHEN("he speaks")
        {
            auto const parsed_before = fixture.store().state_events_parsed.value();
            auto const result = say("second");

            THEN("his message is denied without reading his profile changes")
            {
                CHECK(result == "soft_failed");
                CHECK(fixture.store().state_events_parsed.value() - parsed_before < 20U);
            }
        }
    }
}

SCENARIO("A member cannot keep his ban out with a change of his own profile in the list",
         "[pdu_ingestion][peer_state][security]")
{
    auto const version = every_version();
    GIVEN("a change of bob's profile that is held here, and another one in a list without the administrator, version " +
          version)
    {
        auto fixture = PeerStateFixture{version};
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {carol, 100}
        }));
        auto const base = fixture.tips;
        auto const old_state = fixture.state();
        auto const profile = [](std::string const& name) {
            return object({
                {"membership",  text("join")},
                {"displayname", text(name)  }
            });
        };
        auto const held = fixture.compose(bob, "m.room.member", bob, profile("held"), base);
        REQUIRE(fixture.send(hostile, held) == "accepted");
        auto known = old_state;
        auto const descends = GENERATE(true, false);
        INFO("the listed change descends from the held one: " << descends);
        if (descends)
        {
            known["m.room.member|" + bob] = held.id;
        }
        // Older by its time, so that the room keeps the held one.
        fixture.forced_time = 1;
        auto const other = fixture.compose(bob, "m.room.member", bob, profile("other"), base, known, true);
        fixture.forced_time.reset();
        auto list = thin(old_state);
        list["m.room.member|" + bob] = other.id;
        REQUIRE(fixture.strike(list) == "accepted");
        REQUIRE(fixture.is_current(held));

        WHEN("the administrator bans him")
        {
            auto const ban = fixture.compose(carol, "m.room.member", bob, membership("ban"), fixture.tips);
            auto const result = fixture.send(honest, ban);

            THEN("the ban takes effect")
            {
                CHECK(result == "accepted");
                CHECK(fixture.is_current(ban));
            }
        }
    }
}

SCENARIO("A ban that a list names hides the user although it does not descend from his held membership",
         "[pdu_ingestion][peer_state][security]")
{
    auto const version = every_version();
    GIVEN("a change of bob's profile that is held here, and a ban made at the same time, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {carol, 100}
        }));
        auto const state = fixture.state();
        auto const base = fixture.tips;
        auto const change = fixture.compose(bob, "m.room.member", bob,
                                            object({
                                                {"membership",  text("join")},
                                                {"displayname", text("b")   }
        }),
                                            base, state, true);
        REQUIRE(fixture.send(hostile, change) == "accepted");
        auto const ban = fixture.compose(carol, "m.room.member", bob, membership("ban"), base, state);
        auto known = state;
        known["m.room.member|" + bob] = change.id;
        auto truth = state;
        truth["m.room.member|" + bob] = ban.id;

        WHEN("he writes where the list has the ban, and the ban arrives after that")
        {
            auto const hidden = fixture.message_on_list(truth, state, true);
            auto const said =
                fixture.compose(bob, "m.room.message", std::nullopt, message("said"), {hidden.id}, known, true);
            auto const spoken = fixture.send(hostile, said);

            THEN("he is not heard, before the ban arrives or after")
            {
                CHECK(spoken == "soft_failed");
                fixture.check_without_effect(said);
                CHECK(fixture.send(honest, ban) == "accepted");
                CHECK(fixture.is_current(ban));
                auto const more =
                    fixture.compose(bob, "m.room.message", std::nullopt, message("more"), {said.id}, known, true);
                CHECK(fixture.send(hostile, more) == "soft_failed");
                fixture.check_without_effect(more);
            }
        }
    }
}

SCENARIO("A change of the administrator is accepted however long ago the held value was", "[pdu_ingestion][peer_state]")
{
    GIVEN("a join rule and a topic set before 1,005 events that rest on a list")
    {
        auto fixture = PeerStateFixture{"11"};
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {carol, 100}
        }));
        auto const topic = fixture.compose(carol, "m.room.topic", "",
                                           object({
                                               {"topic", text("newer")}
        }),
                                           fixture.tips);
        REQUIRE(fixture.send(honest, topic) == "accepted");
        auto without_her = fixture.state();
        without_her.erase("m.room.member|" + carol);
        REQUIRE(fixture.strike(fixture.state()) == "accepted");
        fixture.say_locally("names every tip");
        auto pdus = std::string{};
        for (auto index = 1; index <= 1005; ++index)
        {
            auto const said = fixture.compose(bob, "m.room.message", std::nullopt, message("m"), fixture.tips);
            pdus += (pdus.empty() ? "" : ",") + said.json;
            if (index % 50 == 0 || index == 1005)
            {
                fixture.send_json(hostile, pdus);
                REQUIRE(fixture.status(said.id) == "accepted");
                pdus.clear();
            }
        }

        WHEN("she closes the room, and the state before that is a list without her")
        {
            REQUIRE(fixture.strike(without_her) == "accepted");
            auto const closed = fixture.compose(carol, "m.room.join_rules", "",
                                                object({
                                                    {"join_rule", text("invite")}
            }),
                                                fixture.tips);

            THEN("the rule takes effect")
            {
                CHECK(fixture.send(honest, closed) == "accepted");
                CHECK(fixture.is_current(closed));
            }
        }

        WHEN("an older topic of hers arrives, where the state before it is a list without her")
        {
            REQUIRE(fixture.strike(without_her) == "accepted");
            fixture.forced_time = 1;
            auto const older = fixture.compose(carol, "m.room.topic", "",
                                               object({
                                                   {"topic", text("older")}
            }),
                                               fixture.tips);
            fixture.forced_time.reset();

            THEN("it is resolved with the held one, which stays")
            {
                CHECK(fixture.send(honest, older) == "accepted");
                CHECK(fixture.is_current(topic));
            }
        }
    }
}

SCENARIO("A change lost to a value only a list named is made good by the next one", "[pdu_ingestion][peer_state]")
{
    auto const version = every_version();
    GIVEN("a topic that only a list named, without the membership of its sender, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {carol, 100}
        }));
        auto const topic = [&fixture](std::string const& value) {
            return fixture.compose(carol, "m.room.topic", "",
                                   object({
                                       {"topic", text(value)}
            }),
                                   fixture.tips);
        };
        auto list = fixture.state();
        list.erase("m.room.member|" + carol);
        auto const second = topic("second");
        list["m.room.topic|"] = second.id;
        REQUIRE(fixture.strike(list) == "accepted");
        REQUIRE(fixture.is_current(second));

        WHEN("its own server delivers it, and she changes the topic, writes, and changes it again")
        {
            auto const delivered = fixture.send(honest, second);
            auto const third = topic("third");
            auto const third_status = fixture.send(honest, third);
            auto const said = fixture.compose(carol, "m.room.message", std::nullopt, message("said"), fixture.tips);
            auto const said_status = fixture.send(honest, said);
            auto const third_was_current = fixture.is_current(third);
            auto const fourth = topic("fourth");

            THEN("the first change is lost, and the one after her message takes effect")
            {
                CHECK(delivered == "outlier");
                CHECK(third_status == "soft_failed");
                CHECK(said_status == "accepted");
                CHECK_FALSE(third_was_current);
                CHECK(fixture.send(honest, fourth) == "accepted");
                CHECK(fixture.is_current(fourth));
            }
        }
    }
}

SCENARIO("A restricted join is judged under a listed state", "[pdu_ingestion][peer_state][security]")
{
    auto const version = GENERATE(std::string{"10"}, std::string{"12"});
    GIVEN("a restricted room and a join that a member of the honest server authorised, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        fixture.set_state("m.room.power_levels", fixture.levels({}));
        fixture.set_state("m.room.join_rules",
                          object({
                              {"join_rule", text("restricted")                      },
                              {"allow",     canonicaljson::Value{canonicaljson::Array{canonicaljson::Value{object({
                                            {"type", text("m.room_membership")},
                                            {"room_id", text("!other:" + honest)},
                                        })}}}},
        }));
        auto const known = fixture.state();
        auto const list_has_him = GENERATE(true, false);
        INFO("the list names the authorising user: " << list_has_him);
        auto list = known;
        if (!list_has_him)
        {
            list.erase("m.room.member|" + carol);
        }
        auto const joins = [&](std::string const& after) {
            return fixture.compose(
                mallory, "m.room.member", mallory,
                object({
                    {"membership",                       text("join")},
                    {"join_authorised_via_users_server", text(carol) }
            }),
                {after}, known, true);
        };

        WHEN("the user joins and writes")
        {
            auto const joined = joins(fixture.message_on_list(list).id);
            auto const result = fixture.send(hostile, joined);
            auto after = known;
            after["m.room.member|" + mallory] = joined.id;
            auto const said =
                fixture.compose(mallory, "m.room.message", std::nullopt, message("said"), {joined.id}, after, true);

            THEN("the join takes effect")
            {
                CHECK(result == "accepted");
                CHECK(fixture.is_current(joined));
                CHECK(fixture.send(hostile, said) == "accepted");
                CHECK(fixture.is_shown(said));
            }
        }

        WHEN("the authorising user was removed before the join arrives")
        {
            REQUIRE(fixture.client("POST", fixture.room_path() + "/kick", R"({"user_id":")" + carol + "\"}").status ==
                    200U);
            auto const hidden = fixture.message_on_list(list, known, true);
            auto const joined = joins(hidden.id);
            auto const result = fixture.send(hostile, joined);

            THEN("the join has no effect")
            {
                CHECK(result == "soft_failed");
                fixture.check_without_effect(joined);
            }
        }
    }
}

SCENARIO("A ban that arrives after its unban is known does not come back", "[pdu_ingestion][peer_state][security]")
{
    auto const version = GENERATE(std::string{"10"}, std::string{"12"});
    GIVEN("a ban and an unban among more missed events than are fetched one by one, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        auto const old_state = fixture.state();
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {carol, 100}
        }));
        auto const after_an_attack = GENERATE(false, true);
        INFO("after a list without the administrator: " << after_an_attack);
        if (after_an_attack)
        {
            REQUIRE(fixture.strike(thin(old_state)) == "accepted");
        }
        auto const ban = fixture.compose(carol, "m.room.member", bob, membership("ban"), fixture.tips);
        auto const lifted = fixture.compose(carol, "m.room.member", bob, membership("leave"), fixture.tips);
        fixture.miss_messages(25);
        auto const news = fixture.compose(dave, "m.room.message", std::nullopt, message("news"), fixture.tips);
        REQUIRE(fixture.send(honest, news) == "accepted");
        REQUIRE(fixture.rests_on_a_list(news.id));
        REQUIRE(fixture.is_current(lifted));

        WHEN("the ban arrives")
        {
            auto const result = fixture.send(honest, ban);

            THEN("the unban stays, and he can join and write")
            {
                CHECK(result != "rejected");
                CHECK(fixture.is_current(lifted));
                auto const joined = fixture.compose(bob, "m.room.member", bob, membership("join"), fixture.tips);
                CHECK(fixture.send(hostile, joined) == "accepted");
                CHECK(fixture.is_current(joined));
                auto const said = fixture.compose(bob, "m.room.message", std::nullopt, message("said"), fixture.tips);
                CHECK(fixture.send(hostile, said) == "accepted");
                CHECK(fixture.is_shown(said));
            }
        }
    }
}

SCENARIO(
    "Power levels by someone who has been removed since do not take effect although they descend from the held ones",
    "[pdu_ingestion][peer_state][security]")
{
    auto const version = GENERATE(std::string{"10"}, std::string{"12"});
    GIVEN("a moderator who was kicked, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {carol, 90}
        }));
        auto const old_state = fixture.state();
        auto const levels = fixture.current("m.room.power_levels");
        REQUIRE(fixture.client("POST", fixture.room_path() + "/kick", R"({"user_id":")" + carol + "\"}").status ==
                200U);
        fixture.learn_local_events();
        auto const list_is_true = GENERATE(true, false);
        INFO("true list: " << list_is_true);
        REQUIRE(fixture.strike(list_is_true ? fixture.state() : old_state) == "accepted");

        WHEN("she gives dave power, naming the held levels and her old membership, and he bans bob with it")
        {
            auto const takeover = fixture.compose(carol, "m.room.power_levels", "",
                                                  fixture.levels({
                                                      {carol, 90},
                                                      {dave,  90}
            }),
                                                  fixture.tips, old_state, true);
            auto const taken = fixture.send(honest, takeover);
            auto known = old_state;
            known["m.room.power_levels|"] = takeover.id;
            auto const ban = fixture.compose(dave, "m.room.member", bob, membership("ban"), {takeover.id}, known, true);
            auto const banned = fixture.send(honest, ban);

            THEN("neither has an effect")
            {
                CHECK(taken == "soft_failed");
                fixture.check_without_effect(takeover);
                CHECK(banned == "soft_failed");
                fixture.check_without_effect(ban);
                CHECK(fixture.current("m.room.power_levels") == levels);
            }
        }
    }
}

SCENARIO("Two servers that set different join rules while they were apart agree again", "[pdu_ingestion][peer_state]")
{
    auto const version = GENERATE(std::string{"10"}, std::string{"12"});
    GIVEN("a rule set here and another one set by the honest server, each unknown to the other, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {carol, 100}
        }));
        // A change of hers before the split puts her membership into the auth chains of both sides, so that only the
        // senders' power and the times order the two rules.
        REQUIRE(fixture.send(honest, fixture.compose(carol, "m.room.topic", "",
                                                     object({
                                                         {"topic", text("both")}
        }),
                                                     fixture.tips)) == "accepted");
        auto const base = fixture.tips;
        auto const their_rule_is_later = GENERATE(true, false);
        INFO("their rule is the later one: " << their_rule_is_later);
        auto here = std::string{};
        auto our_tips = std::vector<std::string>{};
        auto const close_here = [&] {
            here = fixture.set_state("m.room.join_rules", object({
                                                              {"join_rule", text("invite")}
            }));
            our_tips = {here};
        };
        if (their_rule_is_later)
        {
            close_here();
        }
        fixture.tips = base;
        auto const there = fixture.compose(carol, "m.room.join_rules", "",
                                           object({
                                               {"join_rule",        text("public")},
                                               {"org.example.mark", text("theirs")}
        }),
                                           base);
        fixture.miss_messages(25);
        auto their_tips = fixture.tips;
        if (!their_rule_is_later)
        {
            close_here();
        }
        fixture.tips = their_tips;
        auto const news = fixture.compose(dave, "m.room.message", std::nullopt, message("news"), their_tips);

        WHEN("their events arrive, one that names both sides after them, and then a stranger's join")
        {
            auto const news_status = fixture.send(honest, news);
            auto const after_news = fixture.current("m.room.join_rules");
            auto const merged =
                fixture.compose(carol, "m.room.message", std::nullopt, message("merged"), {news.id, our_tips.front()});
            fixture.tips = {merged.id};
            auto const merged_status = fixture.send(honest, merged);
            // The creator of a version 12 room has more power than anyone, so his rule is sorted first.
            auto const theirs_holds = their_rule_is_later || version == "12";
            auto const kept = theirs_holds ? there.id : here;
            auto known = fixture.state();
            known["m.room.join_rules|"] = kept;
            auto const joined =
                fixture.compose(mallory, "m.room.member", mallory, membership("join"), {merged.id}, known, true);
            auto const join_status = fixture.send(hostile, joined);

            THEN("the rule that state resolution keeps is current, and later changes are accepted")
            {
                CHECK(news_status == "accepted");
                CHECK(after_news == kept);
                CHECK(merged_status == "accepted");
                CHECK(fixture.current("m.room.join_rules") == kept);
                CHECK(join_status == (theirs_holds ? "accepted" : "rejected"));
                CHECK(fixture.is_current(joined) == theirs_holds);
                auto const next = fixture.compose(carol, "m.room.join_rules", "",
                                                  object({
                                                      {"join_rule", text("knock")}
                }),
                                                  {merged.id});
                CHECK(fixture.send(honest, next) == "accepted");
                CHECK(fixture.is_current(next));
                auto const ban = fixture.compose(carol, "m.room.member", bob, membership("ban"), fixture.tips);
                CHECK(fixture.send(honest, ban) == "accepted");
                CHECK(fixture.is_current(ban));
            }
        }
    }
}

SCENARIO("A server that was away for a day gets the room's news by a list", "[pdu_ingestion][peer_state]")
{
    auto const version = GENERATE(std::string{"10"}, std::string{"12"});
    GIVEN("a day in which the room changed its administrators, rules and members, version " + version)
    {
        auto fixture = PeerStateFixture{version};
        fixture.set_state("m.room.power_levels", fixture.levels({
                                                     {dave, 100}
        }));
        fixture.join(mallory);
        auto const miss = [&fixture](std::string const& sender, std::string const& type, std::string const& key,
                                     canonicaljson::Object content) {
            auto event = fixture.compose(sender, type, key, std::move(content), fixture.tips);
            fixture.miss_messages(10);
            return event;
        };
        auto changes = std::vector<RoomEvent>{};
        changes.push_back(miss(dave, "m.room.power_levels", "",
                               fixture.levels({
                                   {dave,  100},
                                   {carol, 100}
        })));
        changes.push_back(miss(carol, "m.room.join_rules", "",
                               object({
                                   {"join_rule", text("invite")}
        })));
        std::ignore = miss(carol, "m.room.member", zoe, membership("invite"));
        changes.push_back(miss(zoe, "m.room.member", zoe, membership("join")));
        changes.push_back(miss(carol, "m.room.member", mallory, membership("ban")));
        changes.push_back(miss(dave, "m.room.topic", "",
                               object({
                                   {"topic", text("news")}
        })));

        WHEN("the first event it gets is a message of the member who joined meanwhile")
        {
            auto const news = fixture.compose(zoe, "m.room.message", std::nullopt, message("news"), fixture.tips);
            auto const result = fixture.send(honest, news);
            if (GENERATE(false, true))
            {
                fixture.restart();
            }

            THEN("it has every change, and what follows is judged on them")
            {
                CHECK(result == "accepted");
                CHECK(fixture.rests_on_a_list(news.id));
                CHECK(fixture.is_shown(news));
                for (auto const& change : changes)
                {
                    INFO(change.type << " " << change.state_key);
                    CHECK(fixture.is_current(change));
                }
                auto known = fixture.state();
                known.erase("m.room.member|" + mallory);
                auto const again =
                    fixture.compose(mallory, "m.room.member", mallory, membership("join"), fixture.tips, known, true);
                CHECK(fixture.send(hostile, again) != "accepted");
                fixture.check_without_effect(again);
                fixture.say_locally("back");
                auto const ban = fixture.compose(carol, "m.room.member", bob, membership("ban"), fixture.tips);
                CHECK(fixture.send(honest, ban) == "accepted");
                CHECK(fixture.is_current(ban));
                auto const next = fixture.compose(zoe, "m.room.message", std::nullopt, message("next"), fixture.tips);
                CHECK(fixture.send(honest, next) == "accepted");
                CHECK(fixture.is_shown(next));
            }
        }
    }
}
