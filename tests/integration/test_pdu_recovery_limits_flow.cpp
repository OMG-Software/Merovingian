// SPDX-License-Identifier: GPL-3.0-or-later

// ADR-0949 and ADR-0896: how much of the server one remote server, or all of them together, can hold while this
// server fetches the missing history of their PDUs, and in what order retained PDUs are retried. The ingest path is
// the real one; only the network round trip of the signature-verified fetches is replaced
// (HomeserverRuntime::test_worker_outbound_route). Tags: [pdu_ingestion][pdu_recovery].
//
// Spec: docs/matrix-v1.19-spec/server-server-api.md "Backfilling and retrieving missing events" (the receiver fills
// a gap itself, how is its own choice) and "Transactions" (a PDU with no error was handled; a server sends one
// transaction at a time).

#include "../FederationSigningTestSupport.hpp"
#include "../support/FreeParseMemory.hpp"
#include "../support/JoiningThreads.hpp"
#include "../support/RemoteRoomFixture.hpp"
#include "../support/RequireValue.hpp"
#include "../support/TempDirectory.hpp"
#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/core/ParseMemoryPermit.hpp"
#include "merovingian/database/PersistentDeferredPdu.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/events/EventSigner.hpp"
#include "merovingian/federation/CachedServerDiscovery.hpp"
#include "merovingian/federation/FederationRemoteRuntime.hpp"
#include "merovingian/federation/InboundPduEnvelope.hpp"
#include "merovingian/federation/InboundRequest.hpp"
#include "merovingian/federation/OutboundCall.hpp"
#include "merovingian/federation/OutboundTransactionSupport.hpp"
#include "merovingian/federation/PduIngestionResult.hpp"
#include "merovingian/federation/PduIngestionStatus.hpp"
#include "merovingian/federation/RecoveryKeyQueue.hpp"
#include "merovingian/federation/RecoveryKeyScope.hpp"
#include "merovingian/federation/RecoveryKeyServers.hpp"
#include "merovingian/federation/RemoteKeyCache.hpp"
#include "merovingian/federation/ResolvedAddressSet.hpp"
#include "merovingian/federation/ServerDiscoveryNetwork.hpp"
#include "merovingian/federation/SrvRecord.hpp"
#include "merovingian/federation/WellKnownServerResult.hpp"
#include "merovingian/homeserver/DeferredPduRetry.hpp"
#include "merovingian/homeserver/DeferredPduRetryJob.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/KeyServerCache.hpp"
#include "merovingian/homeserver/LocalHttpRequest.hpp"
#include "merovingian/homeserver/LocalHttpResponse.hpp"
#include "merovingian/homeserver/LocalHttpRouter.hpp"
#include "merovingian/homeserver/PduRecoveryLedger.hpp"
#include "merovingian/homeserver/PduRecoveryScope.hpp"
#include "merovingian/homeserver/RuntimeMutex.hpp"
#include "merovingian/homeserver/RuntimeStartResult.hpp"
#include "merovingian/homeserver/StopFlag.hpp"
#include "merovingian/homeserver/TestOnlyForcedOutboundResolution.hpp"
#include "merovingian/homeserver/WaitingKeyLookups.hpp"
#include "merovingian/homeserver/WorkerPool.hpp"
#include "merovingian/http/OutboundError.hpp"
#include "merovingian/http/OutboundRequest.hpp"
#include "merovingian/http/OutboundResult.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace
{

using namespace merovingian;
using namespace merovingian::tests::remote_room;
using merovingian::federation::InboundPduEnvelope;
using merovingian::federation::PduIngestionStatus;

[[nodiscard]] auto http_answer(std::uint16_t status, std::string body) -> http::OutboundResult
{
    auto result = http::OutboundResult{};
    result.ok = true;
    result.response.status = status;
    result.response.body = std::move(body);
    return result;
}

// The sending servers, as main's fetches see them: each recovery starts with one /get_missing_events that names the
// PDU, which is what is recorded and counted. What is asked for after it is never found.
class SendingServers final
{
public:
    // The PDU whose missing parent is served, as the body of its /get_missing_events answer.
    [[nodiscard]] auto parents() -> std::map<std::string, std::string>&
    {
        return m_parents;
    }

    // The events that /event/{eventId} serves, by the ID as the URL has it.
    [[nodiscard]] auto events() -> std::map<std::string, std::string>&
    {
        return m_events;
    }

    // PDUs whose recovery does not end until release().
    [[nodiscard]] auto held() -> std::set<std::string>&
    {
        return m_held;
    }

    // PDUs whose server never answers: the fetch runs into its own timeout.
    [[nodiscard]] auto silent() -> std::set<std::string>&
    {
        return m_silent;
    }

    [[nodiscard]] auto answer(http::OutboundRequest const& request) -> http::OutboundResult
    {
        constexpr auto single = std::string_view{"/_matrix/federation/v1/event/"};
        if (auto const start = request.url.find(single); start != std::string::npos)
        {
            auto const event = m_events.find(request.url.substr(start + single.size()));
            return event == m_events.end() ? http_answer(404U, R"({"errcode":"M_NOT_FOUND"})")
                                           : http_answer(200U, R"({"pdus":[)" + event->second + "]}");
        }
        constexpr auto marker = std::string_view{R"("latest_events":[")"};
        auto const at = request.body.find(marker);
        if (request.url.find("/get_missing_events/") == std::string::npos || at == std::string::npos)
        {
            return http_answer(404U, R"({"errcode":"M_NOT_FOUND"})");
        }
        auto const begin = at + marker.size();
        auto const pdu = request.body.substr(begin, request.body.find('"', begin) - begin);
        {
            auto lock = std::unique_lock{m_mutex};
            m_asked.push_back(pdu);
            m_changed.notify_all();
            if (m_held.contains(pdu))
            {
                m_changed.wait(lock, [this] {
                    return m_released;
                });
            }
        }
        if (m_silent.contains(pdu))
        {
            std::this_thread::sleep_for(std::chrono::seconds{request.total_timeout_seconds});
            return {false, {}, http::OutboundError::timeout, "no answer"};
        }
        auto const parent = m_parents.find(pdu);
        return parent == m_parents.end() ? http_answer(404U, R"({"errcode":"M_NOT_FOUND"})")
                                         : http_answer(200U, R"({"events":[)" + parent->second + "]}");
    }

    // The PDUs whose recovery was started, in order.
    [[nodiscard]] auto asked() const -> std::vector<std::string>
    {
        auto const lock = std::lock_guard{m_mutex};
        return m_asked;
    }

    // False when fewer than `count` recoveries have started within a generous time.
    [[nodiscard]] auto wait_until_asked(std::size_t count) -> bool
    {
        auto lock = std::unique_lock{m_mutex};
        return m_changed.wait_for(lock, std::chrono::seconds{60}, [&] {
            return m_asked.size() >= count;
        });
    }

    auto release() noexcept -> void
    {
        {
            auto const lock = std::lock_guard{m_mutex};
            m_released = true;
        }
        m_changed.notify_all();
    }

private:
    std::map<std::string, std::string> m_parents{};
    std::map<std::string, std::string> m_events{};
    std::set<std::string> m_held{};
    std::set<std::string> m_silent{};
    mutable std::mutex m_mutex{};
    std::condition_variable m_changed{};
    std::vector<std::string> m_asked{};
    bool m_released{false};
};

// Lets the held recoveries end on every way out of a scenario. Declare it after the threads that run them, so that a
// failed REQUIRE releases them before they are joined.
class ReleaseOnExit final
{
public:
    explicit ReleaseOnExit(SendingServers& servers) noexcept
        : m_servers{servers}
    {
    }
    ~ReleaseOnExit() noexcept
    {
        m_servers.release();
    }
    ReleaseOnExit(ReleaseOnExit const&) = delete;
    auto operator=(ReleaseOnExit const&) -> ReleaseOnExit& = delete;
    ReleaseOnExit(ReleaseOnExit&&) = delete;
    auto operator=(ReleaseOnExit&&) -> ReleaseOnExit& = delete;

private:
    SendingServers& m_servers;
};

// A directory of its own, removed with everything in it.
class ScratchDirectory final
{
public:
    ScratchDirectory()
    {
        std::filesystem::create_directory(m_path);
    }
    ~ScratchDirectory() noexcept
    {
        auto ignored = std::error_code{};
        std::ignore = std::filesystem::remove_all(m_path, ignored);
    }
    ScratchDirectory(ScratchDirectory const&) = delete;
    auto operator=(ScratchDirectory const&) -> ScratchDirectory& = delete;
    ScratchDirectory(ScratchDirectory&&) = delete;
    auto operator=(ScratchDirectory&&) -> ScratchDirectory& = delete;

    [[nodiscard]] auto path() const -> std::filesystem::path const&
    {
        return m_path;
    }

private:
    std::filesystem::path m_path{tests::unique_temporary_path("merovingian-recovery-limits", "")};
};

// A room with a joined remote member, and PDUs of that member with a gap. The server that carries a PDU
// (envelope.origin) is the one the history is fetched from; it need not be the author's.
class LimitsFixture final
{
public:
    LimitsFixture()
        : m_started{homeserver::start_runtime(config_with_sqlite(m_directory.path() / "limits.sqlite3"))}
    {
        REQUIRE(m_started.started);
        homeserver::wire_federation_callbacks(runtime());
        runtime().federation.remote_key_resolver = genuine_key_resolver();
        auto remote = remote_runtime();
        // A request is accepted only from a server that discovery resolved to a public address.
        remote.discovery.resolved_host = "203.0.113.21";
        remote.discovery.resolved_addresses = {"203.0.113.21"};
        REQUIRE(database::store_server_signing_key(
            runtime().database.persistent_store, {std::string{remote_server}, std::string{remote_key_id},
                                                  events::matrix_base64_from_bytes(remote.signing_key.public_key_bytes),
                                                  remote.signing_key.valid_until_ts}));
        runtime().federation.remotes.push_back(remote);
        seed_room_with_genesis_state_group(runtime(), room_id());
        runtime().deferred_pdu_retry_wake = [this] {
            ++m_retry_wakes;
        };
        runtime().test_worker_outbound_route = [this](http::OutboundRequest const& request) {
            return m_servers.answer(request);
        };
    }
    LimitsFixture(LimitsFixture const&) = delete;
    auto operator=(LimitsFixture const&) -> LimitsFixture& = delete;
    LimitsFixture(LimitsFixture&&) = delete;
    auto operator=(LimitsFixture&&) -> LimitsFixture& = delete;
    ~LimitsFixture() = default;

    [[nodiscard]] auto runtime() -> homeserver::HomeserverRuntime&
    {
        return m_started.runtime;
    }

    // A PDU carried by `origin` whose parent no server has.
    [[nodiscard]] auto unfillable(std::string const& origin, std::string const& room = room_id(),
                                  std::size_t body_bytes = 1U) -> InboundPduEnvelope
    {
        ++m_sequence;
        auto digits = std::to_string(m_sequence);
        return message(origin, room, "$" + std::string(43U - digits.size(), 'A') + digits, body_bytes);
    }

    // A PDU carried by `origin` with one missing parent, which `origin` serves.
    [[nodiscard]] auto fillable(std::string const& origin) -> InboundPduEnvelope
    {
        auto const parent = message(origin, room_id(), room_id() + ":member", 1U);
        auto pdu = message(origin, room_id(), parent.event_id, 1U);
        m_servers.parents()[pdu.event_id] = parent.json;
        return pdu;
    }

    // A PDU carried by `origin` with `count` missing parents, which `origin` serves one by one.
    [[nodiscard]] auto fillable_one_by_one(std::string const& origin, std::size_t count) -> InboundPduEnvelope
    {
        auto parents = std::vector<std::string>{};
        for (auto number = std::size_t{0U}; number < count; ++number)
        {
            auto const parent = message(origin, room_id(), room_id() + ":member", 1U);
            m_servers.events()["%24" + parent.event_id.substr(1U)] = parent.json;
            parents.push_back(parent.event_id);
        }
        return message(origin, room_id(), parents, 1U);
    }

    // As fillable, but the parent is signed with a key this server has never seen, of a server that does not answer
    // when it is asked for its keys (see silent_keys).
    [[nodiscard]] auto fillable_with_silent_key(std::string const& origin) -> InboundPduEnvelope
    {
        auto pdu = fillable(origin);
        auto& parent = m_servers.parents().at(pdu.event_id);
        auto const at = parent.find(remote_key_id);
        REQUIRE(at != std::string::npos);
        // The key ID is not part of what is signed, so the event keeps its ID.
        parent.replace(at, std::string_view{remote_key_id}.size(), "ed25519:n" + std::to_string(++m_sequence));
        return pdu;
    }

    // From now on the author's server answers no request for a key: a lookup lasts as long as it may.
    auto silent_keys() -> void
    {
        runtime().federation.remote_key_resolver =
            [this](std::string_view /*server*/,
                   std::string_view key_id) -> std::optional<federation::FederationRemoteRuntime> {
            m_keys_asked.emplace_back(key_id);
            std::this_thread::sleep_until(federation::RecoveryKeyScope::lookup_deadline().value_or(
                std::chrono::steady_clock::now() + ordinary_key_timeout));
            return std::nullopt;
        };
    }

    // From now on the author's server has every key asked for, and needs four seconds to answer. The time is not waited
    // for when the lookup has it. A key found is stored, as the real resolver does.
    auto slow_keys() -> void
    {
        auto const genuine = genuine_key_resolver();
        runtime().federation.cached_pdu_key_lookup = [this](std::string_view server, std::string_view key_id) {
            return federation::find_cached_remote_key(runtime().database.persistent_store, server, key_id);
        };
        runtime().federation.remote_key_resolver =
            [this, genuine](std::string_view server,
                            std::string_view key_id) -> std::optional<federation::FederationRemoteRuntime> {
            m_keys_asked.emplace_back(key_id);
            auto const deadline = federation::RecoveryKeyScope::lookup_deadline();
            if (deadline.has_value() && *deadline < std::chrono::steady_clock::now() + ordinary_key_timeout)
            {
                std::this_thread::sleep_until(*deadline);
                return std::nullopt;
            }
            auto found = genuine(server, remote_key_id);
            REQUIRE(found.has_value());
            found->signing_key.key_id = key_id;
            REQUIRE(database::store_server_signing_key(
                runtime().database.persistent_store,
                {std::string{server}, std::string{key_id},
                 events::matrix_base64_from_bytes(found->signing_key.public_key_bytes),
                 found->signing_key.valid_until_ts}));
            return found;
        };
    }

    [[nodiscard]] auto ingest(InboundPduEnvelope const& pdu) -> PduIngestionStatus
    {
        return homeserver::ingest_pdu_event(runtime(), pdu).status;
    }

    [[nodiscard]] auto retained(std::string_view event_id) -> std::optional<database::PersistentDeferredPdu>
    {
        auto const& rows = runtime().database.persistent_store.deferred_pdus;
        auto const row = std::ranges::find(rows, event_id, &database::PersistentDeferredPdu::event_id);
        return row == rows.end() ? std::nullopt : std::optional{*row};
    }

    [[nodiscard]] auto stored(std::string_view event_id) -> bool
    {
        return runtime().database.persistent_store.events.contains(std::string{event_id});
    }

    auto retry() -> void
    {
        std::ignore = homeserver::retry_deferred_pdus(runtime(), homeserver::StopFlag{});
    }

    [[nodiscard]] static auto room_id() -> std::string const&
    {
        static auto const id = std::string{"!recovery-limits:local.example.org"};
        return id;
    }

    // What a lookup outside any recovery takes here when it is not answered.
    static constexpr auto ordinary_key_timeout = std::chrono::seconds{4};

    [[nodiscard]] auto servers() -> SendingServers&
    {
        return m_servers;
    }

    [[nodiscard]] auto retry_wakes() const -> std::size_t
    {
        return m_retry_wakes;
    }

    [[nodiscard]] auto keys_asked() -> std::vector<std::string>&
    {
        return m_keys_asked;
    }

private:
    [[nodiscard]] auto message(std::string const& origin, std::string const& room, std::string const& prev_event_id,
                               std::size_t body_bytes) -> InboundPduEnvelope
    {
        return message(origin, room, std::vector{prev_event_id}, body_bytes);
    }

    [[nodiscard]] auto message(std::string const& origin, std::string const& room,
                               std::vector<std::string> const& prev_event_ids,
                               std::size_t body_bytes) -> InboundPduEnvelope
    {
        runtime().test_forced_outbound_resolution.try_emplace(
            origin, homeserver::TestOnlyForcedOutboundResolution{"localhost", 1U, {"127.0.0.1"}, {}});
        ++m_sequence;
        auto content = canonicaljson::Object{};
        content.push_back(canonicaljson::make_member("msgtype", canonicaljson::Value{std::string{"m.text"}}));
        content.push_back(canonicaljson::make_member("body", canonicaljson::Value{std::string(body_bytes, 'x')}));
        auto const json = make_remote_event_json(
            room, "m.room.message", std::nullopt, remote_member, std::move(content), prev_event_ids,
            {room + ":create", room + ":pl", room + ":member:bob"}, 9, static_cast<std::int64_t>(m_sequence));
        auto envelope = federation::parse_inbound_pdu_envelope(json, room_version);
        auto kept = tests::require_value(std::move(envelope));
        kept.origin = origin;
        return kept;
    }

    SendingServers m_servers{};
    std::size_t m_retry_wakes{0U};
    std::vector<std::string> m_keys_asked{};
    ScratchDirectory m_directory{};
    homeserver::RuntimeStartResult m_started;
    std::size_t m_sequence{0U};
};

// PUT /send/{txnId} from the remote server, signed as that server signs it.
[[nodiscard]] auto signed_transaction(std::string const& txn_id,
                                      std::vector<InboundPduEnvelope> const& pdus) -> homeserver::LocalHttpRequest
{
    auto body = std::string{R"({"origin":")"} + remote_server + R"(","origin_server_ts":50,"pdus":[)";
    for (auto index = std::size_t{0U}; index < pdus.size(); ++index)
    {
        body += (index == 0U ? "" : ",") + pdus[index].json;
    }
    body += "]}";
    auto call = federation::OutboundCall{};
    call.transaction = federation::make_outbound_transaction(
        local_server, "PUT", "/_matrix/federation/v1/send/" + txn_id, remote_server, body);
    call.key_id = remote_key_id;
    call.secret_key = federation::test::secret_key_buffer(federation::test::keypair_from_seed(remote_key_seed));
    auto const outbound = federation::build_outbound_request(call);
    auto const authorization =
        std::ranges::find(outbound.headers, std::string{"Authorization"}, [](auto const& header) {
            return header.name;
        });
    REQUIRE(authorization != outbound.headers.end());
    auto request = homeserver::LocalHttpRequest{};
    request.method = "PUT";
    request.target = "/_matrix/federation/v1/send/" + txn_id;
    request.body = body;
    request.access_token = authorization->value;
    request.remote_addr = "203.0.113.1";
    return request;
}

// The frame a federation worker relays `pdu` in, with `recovery` (a member with its leading comma) at its end.
[[nodiscard]] auto pdu_ingest_frame(InboundPduEnvelope const& pdu, std::string const& recovery) -> std::string
{
    auto frame = canonicaljson::Object{};
    frame.push_back(canonicaljson::make_member("type", canonicaljson::Value{std::string{"pdu_ingest"}}));
    frame.push_back(canonicaljson::make_member("event_id", canonicaljson::Value{pdu.event_id}));
    frame.push_back(canonicaljson::make_member("room_id", canonicaljson::Value{pdu.room_id}));
    frame.push_back(canonicaljson::make_member("room_version", canonicaljson::Value{std::string{room_version}}));
    frame.push_back(canonicaljson::make_member("sender", canonicaljson::Value{pdu.sender}));
    frame.push_back(canonicaljson::make_member("event_type", canonicaljson::Value{pdu.event_type}));
    frame.push_back(canonicaljson::make_member("json", canonicaljson::Value{pdu.json}));
    frame.push_back(canonicaljson::make_member("origin", canonicaljson::Value{pdu.origin}));
    auto const serialized = canonicaljson::serialize_canonical(canonicaljson::Value{std::move(frame)});
    REQUIRE(serialized.error == canonicaljson::CanonicalJsonError::none);
    return serialized.output.substr(0U, serialized.output.size() - 1U) + recovery + "}";
}

// Whether `condition` becomes true within a generous time.
template <typename Condition>
[[nodiscard]] auto eventually(Condition const& condition) -> bool
{
    for (auto count = 0; count < 1200; ++count)
    {
        if (std::invoke(condition))
        {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{50});
    }
    return false;
}

} // namespace

SCENARIO("One origin has one recovery running and the others are not kept waiting by it",
         "[pdu_ingestion][pdu_recovery][security]")
{
    GIVEN("a server whose PDU has a gap and that does not answer the fetch for its history")
    {
        auto fixture = LimitsFixture{};
        auto const slow = std::string{"slow.example"};
        auto const first = fixture.unfillable(slow);
        auto more = std::vector<InboundPduEnvelope>{};
        for (auto count = 0; count < 5; ++count)
        {
            more.push_back(fixture.unfillable(slow));
        }
        auto const other = fixture.fillable("other.example");
        fixture.servers().held().insert(first.event_id);
        auto threads = tests::JoiningThreads{};
        auto const release = ReleaseOnExit{fixture.servers()};
        threads.emplace_back([&] {
            std::ignore = fixture.ingest(first);
        });
        REQUIRE(fixture.servers().wait_until_asked(1U));

        WHEN("more PDUs with a gap arrive from the same server")
        {
            auto statuses = std::vector<PduIngestionStatus>{};
            for (auto const& pdu : more)
            {
                statuses.push_back(fixture.ingest(pdu));
            }

            THEN("none starts a recovery, and each is retained for the retry job, which is woken")
            {
                CHECK(fixture.servers().asked() == std::vector<std::string>{first.event_id});
                CHECK(std::ranges::count(statuses, PduIngestionStatus::deferred) == 5);
                CHECK(std::ranges::all_of(more, [&](auto const& pdu) {
                    return fixture.retained(pdu.event_id).has_value();
                }));
                CHECK(fixture.retry_wakes() == more.size());
            }
        }

        WHEN("a PDU with a gap arrives from another server")
        {
            auto const status = fixture.ingest(other);

            THEN("its gap is filled at once")
            {
                CHECK(status == PduIngestionStatus::accepted);
                CHECK(fixture.retained(other.event_id) == std::nullopt);
            }
        }

        WHEN("the server's recovery has ended and it sends another gap, this time one it fills")
        {
            fixture.servers().release();
            threads.join();
            auto const later = fixture.fillable(slow);

            THEN("the place is free again")
            {
                CHECK(fixture.ingest(later) == PduIngestionStatus::accepted);
            }
        }
    }
}

SCENARIO("All origins together hold a fixed number of recoveries and the retry job keeps its own",
         "[pdu_ingestion][pdu_recovery][security]")
{
    GIVEN("four servers nothing is known of that do not answer, each with one recovery running, and one that answered")
    {
        auto fixture = LimitsFixture{};
        REQUIRE(fixture.ingest(fixture.fillable("known.example")) == PduIngestionStatus::accepted);
        auto const asked_before = fixture.servers().asked().size();
        auto slow = std::vector<InboundPduEnvelope>{};
        for (auto number = 0; number < 4; ++number)
        {
            slow.push_back(fixture.unfillable("slow" + std::to_string(number) + ".example"));
            fixture.servers().held().insert(slow.back().event_id);
        }
        auto const honest = fixture.fillable("honest.example");
        auto const known = fixture.fillable("known.example");
        auto threads = tests::JoiningThreads{};
        auto const release = ReleaseOnExit{fixture.servers()};
        for (auto const& pdu : slow)
        {
            threads.emplace_back([&fixture, &pdu] {
                std::ignore = fixture.ingest(pdu);
            });
        }
        REQUIRE(fixture.servers().wait_until_asked(asked_before + slow.size()));

        WHEN("the server that has answered before sends a PDU with a gap")
        {
            THEN("its gap is filled at once")
            {
                CHECK(fixture.ingest(known) == PduIngestionStatus::accepted);
            }
        }

        WHEN("a further unknown server sends a PDU with a gap")
        {
            auto const status = fixture.ingest(honest);

            THEN("no further recovery starts and the PDU is retained, not lost")
            {
                CHECK(status == PduIngestionStatus::deferred);
                CHECK(fixture.servers().asked().size() == asked_before + slow.size());
                CHECK(fixture.retained(honest.event_id).has_value());
                CHECK(fixture.retry_wakes() == 1U);
            }

            AND_WHEN("the retry job runs while the four are still held")
            {
                fixture.retry();

                THEN("it fills the gap and places the PDU")
                {
                    CHECK(fixture.stored(honest.event_id));
                    CHECK(fixture.retained(honest.event_id) == std::nullopt);
                }
            }
        }
    }
}

SCENARIO("The PDUs of one transaction share the time for one recovery", "[pdu_ingestion][pdu_recovery][security]")
{
    GIVEN("a time of two seconds for a recovery")
    {
        auto fixture = LimitsFixture{};
        fixture.runtime().federation.config.backfill_timeout_seconds = 2U;

        AND_GIVEN("a transaction of four PDUs with a gap whose server never answers")
        {
            auto pdus = std::vector<InboundPduEnvelope>{};
            for (auto count = 0; count < 4; ++count)
            {
                pdus.push_back(fixture.unfillable(remote_server));
                fixture.servers().silent().insert(pdus.back().event_id);
            }

            WHEN("the transaction is received")
            {
                auto const response =
                    homeserver::handle_federation_http_request(fixture.runtime(), signed_transaction("silent", pdus));

                THEN("one recovery uses the time up, and the transaction succeeds with every PDU retained")
                {
                    INFO(response.body);
                    CHECK(response.status == 200U);
                    CHECK(response.body.find("error") == std::string::npos);
                    CHECK(fixture.servers().asked() == std::vector<std::string>{pdus.front().event_id});
                    CHECK(std::ranges::all_of(pdus, [&](auto const& pdu) {
                        return fixture.retained(pdu.event_id).has_value();
                    }));
                }
            }
        }
    }

    GIVEN("a transaction of three PDUs, each with a gap its server fills")
    {
        auto fixture = LimitsFixture{};
        auto const pdus = std::vector<InboundPduEnvelope>{
            fixture.fillable(remote_server), fixture.fillable(remote_server), fixture.fillable(remote_server)};

        WHEN("the transaction is received")
        {
            auto const response =
                homeserver::handle_federation_http_request(fixture.runtime(), signed_transaction("genuine", pdus));

            THEN("every gap is filled within the request")
            {
                INFO(response.body);
                CHECK(response.status == 200U);
                CHECK(std::ranges::all_of(pdus, [&](auto const& pdu) {
                    return fixture.stored(pdu.event_id);
                }));
                CHECK(fixture.runtime().database.persistent_store.deferred_pdus.empty());
            }
        }
    }
}

SCENARIO("A relayed PDU gets the recovery time its transaction has not used yet",
         "[pdu_ingestion][pdu_recovery][federation-worker][security]")
{
    GIVEN("a PDU with a gap its server fills, relayed by a federation worker")
    {
        auto fixture = LimitsFixture{};
        auto const pdu = fixture.fillable(remote_server);

        WHEN("the worker says the transaction has used more than the whole time")
        {
            auto const result = homeserver::handle_pdu_ingest_request(
                fixture.runtime(), pdu_ingest_frame(pdu, R"(,"recovery_used_ms":3600000)"));

            THEN("main starts no recovery and retains the PDU")
            {
                CHECK(result.status == PduIngestionStatus::deferred);
                CHECK(fixture.servers().asked().empty());
                CHECK(fixture.retained(pdu.event_id).has_value());
            }
        }

        WHEN("the worker names a negative time")
        {
            auto const result = homeserver::handle_pdu_ingest_request(
                fixture.runtime(), pdu_ingest_frame(pdu, R"(,"recovery_used_ms":-1)"));

            THEN("it counts as none used, and the gap is filled")
            {
                CHECK(result.status == PduIngestionStatus::accepted);
            }
        }

        WHEN("the worker says a part of the time is used")
        {
            auto const result = homeserver::handle_pdu_ingest_request(
                fixture.runtime(), pdu_ingest_frame(pdu, R"(,"recovery_used_ms":15000)"));

            THEN("the gap is filled")
            {
                CHECK(result.status == PduIngestionStatus::accepted);
            }
        }
    }
}

SCENARIO("A retained PDU is retried although another origin's older rows would use all the time",
         "[pdu_ingestion][pdu_recovery][deferred_pdu][security]")
{
    GIVEN("35 retained PDUs of a server that has stopped answering, and after them one of another server")
    {
        auto fixture = LimitsFixture{};
        auto hostile = std::vector<std::string>{};
        for (auto count = 0; count < 35; ++count)
        {
            auto const pdu = fixture.unfillable("hostile.example");
            REQUIRE(fixture.ingest(pdu) == PduIngestionStatus::deferred);
            hostile.push_back(pdu.event_id);
        }
        auto const honest = fixture.fillable("honest.example");
        auto const parent = std::exchange(fixture.servers().parents()[honest.event_id], "{}");
        REQUIRE(fixture.ingest(honest) == PduIngestionStatus::deferred);
        fixture.servers().parents()[honest.event_id] = parent; // its server can answer from now on
        fixture.servers().silent().insert(hostile.begin(), hostile.end());
        fixture.runtime().federation.config.backfill_timeout_seconds = 2U;
        auto const asked_before = fixture.servers().asked().size();

        WHEN("the retry job runs once")
        {
            fixture.retry();
            auto const asked = fixture.servers().asked();

            THEN("the other server's PDU is placed, and the silent server had the time of one recovery")
            {
                CHECK(fixture.stored(honest.event_id));
                CHECK(asked.size() == asked_before + 2U);
            }
            THEN("its rows that were not tried are not charged an attempt")
            {
                auto const& rows = fixture.runtime().database.persistent_store.deferred_pdus;
                CHECK(rows.size() == hostile.size());
                CHECK(std::ranges::count(rows, std::uint32_t{0U}, &database::PersistentDeferredPdu::attempts) == 34);
            }
        }
    }
}

SCENARIO("The origins of retained PDUs take turns, the one that waited longest first",
         "[pdu_ingestion][pdu_recovery][deferred_pdu]")
{
    GIVEN("40 servers with two retained PDUs each, more servers than one pass has places")
    {
        auto fixture = LimitsFixture{};
        auto origin_of = std::map<std::string, std::string>{};
        for (auto number = 0; number < 40; ++number)
        {
            auto const origin = "origin" + std::to_string(number) + ".example";
            for (auto count = 0; count < 2; ++count)
            {
                auto const pdu = fixture.unfillable(origin);
                REQUIRE(fixture.ingest(pdu) == PduIngestionStatus::deferred);
                origin_of[pdu.event_id] = origin;
            }
        }
        auto const before = fixture.servers().asked().size();
        auto const origins_asked = [&] {
            auto origins = std::set<std::string>{};
            auto const asked = fixture.servers().asked();
            for (auto index = before; index < asked.size(); ++index)
            {
                origins.insert(origin_of.at(asked[index]));
            }
            return origins.size();
        };

        WHEN("the retry job runs twice")
        {
            // Whoever has used the least time goes first (ADR-0896), and an answer takes longer on a loaded machine. So
            // each pass starts as if no recovery had taken any time, and only the waiting counts.
            auto const forget_used_time = [&origin_of] {
                using Ledger = homeserver::PduRecoveryLedger;
                auto& ledger = Ledger::process();
                auto last_turns = std::map<std::string, Ledger::Clock::time_point>{};
                for (auto const& [event_id, origin] : origin_of)
                {
                    auto const last_ended = ledger.view(origin, Ledger::Clock::now()).last_ended;
                    REQUIRE(last_ended.has_value());
                    last_turns.insert_or_assign(origin, *last_ended);
                }
                ledger.forget();
                for (auto const& [origin, last_ended] : last_turns)
                {
                    REQUIRE(ledger.try_begin(origin, Ledger::Work::retry_job, 1U, Ledger::short_time, last_ended)
                                .has_value());
                    ledger.finish(origin, Ledger::Work::retry_job, Ledger::Outcome::in_time,
                                  std::chrono::milliseconds{0}, last_ended);
                }
            };
            forget_used_time();
            fixture.retry();
            auto const after_one = origins_asked();
            forget_used_time();
            fixture.retry();
            auto const after_two = origins_asked();

            THEN("the first pass serves as many servers as it has places, and the second the ones left out")
            {
                CHECK(after_one == homeserver::deferred_pdu_retry_batch);
                CHECK(after_two == 40U);
            }
        }
    }

    GIVEN("one server alone with more retained PDUs than one pass has places")
    {
        auto fixture = LimitsFixture{};
        for (auto count = 0; count < 40; ++count)
        {
            REQUIRE(fixture.ingest(fixture.unfillable("only.example")) == PduIngestionStatus::deferred);
        }

        WHEN("the retry job runs twice")
        {
            fixture.retry();
            fixture.retry();

            THEN("every PDU was retried once")
            {
                auto const& rows = fixture.runtime().database.persistent_store.deferred_pdus;
                CHECK(rows.size() == 40U);
                CHECK(std::ranges::count(rows, std::uint32_t{1U}, &database::PersistentDeferredPdu::attempts) == 40);
            }
        }
    }
}

SCENARIO("A server that asks for the first time is served before one that has cost much time",
         "[pdu_ingestion][pdu_recovery][deferred_pdu][security]")
{
    GIVEN("a retained PDU of a server whose recoveries took long, and a newer one of an unknown server")
    {
        auto fixture = LimitsFixture{};
        auto const costly = fixture.unfillable("costly.example");
        auto const unknown = fixture.fillable("unknown.example");
        {
            auto const spent = homeserver::PduRecoveryScope{homeserver::PduRecoveryScope::Work::inbound_request,
                                                            std::chrono::steady_clock::now()};
            REQUIRE(fixture.ingest(costly) == PduIngestionStatus::deferred);
            REQUIRE(fixture.ingest(unknown) == PduIngestionStatus::deferred);
        }
        using Ledger = homeserver::PduRecoveryLedger;
        auto const now = std::chrono::steady_clock::now();
        REQUIRE(Ledger::process()
                    .try_begin("costly.example", Ledger::Work::inbound_request, 8U, std::chrono::seconds{45}, now)
                    .has_value());
        Ledger::process().finish("costly.example", Ledger::Work::inbound_request, Ledger::Outcome::in_time,
                                 std::chrono::seconds{30}, now);

        WHEN("both have a PDU with a gap to be retried, and the costly server sends another")
        {
            fixture.retry();
            auto const order = fixture.servers().asked();
            auto const another = fixture.ingest(fixture.unfillable("costly.example"));

            THEN("the unknown server comes first, and the costly one is asked in its turn only")
            {
                CHECK(order == std::vector<std::string>{unknown.event_id, costly.event_id});
                CHECK(fixture.stored(unknown.event_id));
                CHECK(another == PduIngestionStatus::deferred);
                CHECK(fixture.servers().asked() == order);
            }
        }
    }
}

SCENARIO("One sender cannot keep the others out of the retained PDUs of a room",
         "[pdu_ingestion][pdu_recovery][deferred_pdu][security]")
{
    GIVEN("a server that has retained as many PDUs as a room may have")
    {
        auto fixture = LimitsFixture{};
        auto const flooding = std::string{"flooding.example"};
        auto rows = std::vector<InboundPduEnvelope>{};
        for (auto count = std::size_t{0U}; count < database::max_deferred_pdus_per_room; ++count)
        {
            rows.push_back(fixture.unfillable(flooding));
            REQUIRE(fixture.ingest(rows.back()) == PduIngestionStatus::deferred);
        }

        WHEN("another server sends one with a gap")
        {
            auto const other = fixture.unfillable("other.example");
            auto const status = fixture.ingest(other);

            THEN("it is retained in place of the newest of the first server's")
            {
                CHECK(status == PduIngestionStatus::deferred);
                CHECK(fixture.retained(other.event_id).has_value());
                CHECK(!fixture.retained(rows.back().event_id).has_value());
                CHECK(fixture.retained(rows.front().event_id).has_value());
                CHECK(fixture.runtime().database.persistent_store.deferred_pdus.size() ==
                      database::max_deferred_pdus_per_room);
            }
        }

        WHEN("it sends one more itself, under another name and port of its domain, and a retained one again")
        {
            auto const one_more = fixture.ingest(fixture.unfillable(flooding));
            auto const renamed = fixture.ingest(fixture.unfillable("more.flooding.example:9001"));
            auto const again = fixture.ingest(rows.front());

            THEN("only the further ones of its own name are refused, and none of another domain can go")
            {
                CHECK(one_more == PduIngestionStatus::missing_prev_state);
                CHECK(renamed == PduIngestionStatus::deferred); // in place of one of its own domain's
                CHECK(again == PduIngestionStatus::deferred);
                CHECK(fixture.runtime().database.persistent_store.deferred_pdus.size() ==
                      database::max_deferred_pdus_per_room);
            }
        }
    }
}

// ADR-0896: a server that is known to answer gets a place that many domains with one row each would keep from it. What
// is known of it is in the ledger of recoveries, which the limits ask for the network of an address (/24).
SCENARIO("A server named by an IPv4 address that has answered gets a place in a full room",
         "[pdu_ingestion][pdu_recovery][deferred_pdu][security]")
{
    GIVEN("a room filled by one PDU of such a server and one of each of many domains not known to answer")
    {
        auto fixture = LimitsFixture{};
        auto const address = std::string{"203.0.113.9:8448"};
        auto const answered = GENERATE(true, false);
        CAPTURE(answered);
        // Straight to the table, without the recovery that would make a server one that has answered.
        auto const retain = [&fixture](InboundPduEnvelope const& pdu) {
            auto const lock = homeserver::RuntimeLock{fixture.runtime().mutex};
            return homeserver::defer_unresolved_pdu(fixture.runtime(), pdu, pdu.json);
        };
        auto const own = fixture.unfillable(address);
        REQUIRE((answered ? fixture.ingest(own) == PduIngestionStatus::deferred : retain(own)));
        auto newest = std::string{};
        for (auto count = std::size_t{1U}; count < database::max_deferred_pdus_per_room; ++count)
        {
            auto const pdu = fixture.unfillable("flood" + std::to_string(count) + ".example");
            REQUIRE(retain(pdu));
            newest = pdu.event_id;
        }

        WHEN("that server sends another")
        {
            auto const another = fixture.unfillable(address);
            auto const kept = retain(another);

            THEN("it gets the place of the newest if it answered the recovery of the first, and is refused if not")
            {
                CHECK(kept == answered);
                CHECK(fixture.retained(another.event_id).has_value() == answered);
                CHECK(fixture.retained(newest).has_value() != answered);
                CHECK(fixture.retained(own.event_id).has_value());
            }
        }
    }
}

SCENARIO("A retained PDU stays with the server that sent it first",
         "[pdu_ingestion][pdu_recovery][deferred_pdu][security]")
{
    GIVEN("a retained PDU")
    {
        auto fixture = LimitsFixture{};
        fixture.runtime().federation.config.backfill_timeout_seconds = 2U;
        auto pdu = fixture.unfillable("honest.example");
        REQUIRE(fixture.ingest(pdu) == PduIngestionStatus::deferred);
        auto const send_again = [&](std::string const& origin) {
            auto copy = pdu;
            copy.origin = origin;
            std::ignore = fixture.unfillable(origin); // makes the origin reachable
            REQUIRE(fixture.ingest(copy) == PduIngestionStatus::deferred);
        };

        WHEN("another server that answers sends it again")
        {
            send_again("other.example");

            THEN("it is still asked of the first")
            {
                auto const row = tests::require_value(fixture.retained(pdu.event_id));
                CHECK(row.origin == "honest.example");
            }
        }

        WHEN("the first server fails to answer, and then others send the PDU again")
        {
            auto const silent = fixture.unfillable("honest.example");
            fixture.servers().silent().insert(silent.event_id);
            REQUIRE(fixture.ingest(silent) == PduIngestionStatus::deferred);
            REQUIRE(homeserver::PduRecoveryLedger::process()
                        .view("honest.example", std::chrono::steady_clock::now())
                        .failed);

            THEN("one that answers takes it over")
            {
                send_again("other.example");
                auto const row = tests::require_value(fixture.retained(pdu.event_id));
                CHECK(row.origin == "other.example");
            }
        }
    }
}

SCENARIO("One gap of each of many servers at the same time is filled for every one of them",
         "[pdu_ingestion][pdu_recovery][deferred_pdu][security]")
{
    GIVEN("a room in which 190 servers send a PDU with a gap while no recovery may start")
    {
        auto fixture = LimitsFixture{};
        auto pdus = std::vector<InboundPduEnvelope>{};
        for (auto number = 0; number < 190; ++number)
        {
            pdus.push_back(fixture.fillable("matrix.server" + std::to_string(number) + ".example"));
            auto const spent = homeserver::PduRecoveryScope{homeserver::PduRecoveryScope::Work::inbound_request,
                                                            std::chrono::steady_clock::now()};
            REQUIRE(fixture.ingest(pdus.back()) == PduIngestionStatus::deferred);
        }

        WHEN("the retry job has had its turns")
        {
            for (auto pass = 0; pass < 8; ++pass)
            {
                fixture.retry();
            }

            THEN("every PDU this server has answered for is placed")
            {
                CHECK(std::ranges::count_if(pdus, [&fixture](InboundPduEnvelope const& pdu) {
                          return fixture.stored(pdu.event_id);
                      }) == 190);
                CHECK(fixture.runtime().database.persistent_store.deferred_pdus.empty());
            }
        }
    }
}

SCENARIO("A server that does not answer for its keys costs the servers that deliver its events nothing",
         "[pdu_ingestion][pdu_recovery][security]")
{
    GIVEN("a server that has filled a gap, in a room with an author whose key server is silent")
    {
        auto fixture = LimitsFixture{};
        auto const honest = std::string{"honest.example"};
        REQUIRE(fixture.ingest(fixture.fillable(honest)) == PduIngestionStatus::accepted);
        fixture.silent_keys();
        auto const standing = [&honest] {
            return homeserver::PduRecoveryLedger::process().view(honest, std::chrono::steady_clock::now());
        };

        WHEN("it delivers three events of that author, each under a key ID nobody has seen")
        {
            for (auto count = 0; count < 3; ++count)
            {
                CHECK(fixture.ingest(fixture.fillable_with_silent_key(honest)) == PduIngestionStatus::deferred);
            }

            THEN("the key server is waited for once, and the next gap of the honest server is filled at once")
            {
                CHECK(fixture.keys_asked().size() == 1U);
                CHECK(!standing().failed);
                CHECK(standing().used < std::chrono::seconds{1});
                CHECK(standing().standing == homeserver::PduRecoveryLedger::Standing::trusted);
                CHECK(fixture.ingest(fixture.fillable(honest)) == PduIngestionStatus::accepted);
            }

            THEN("a lookup outside any recovery is made as before, also for a key the recovery could not wait for")
            {
                auto const asked = fixture.keys_asked().front();
                std::ignore =
                    federation::resolve_verification_key(fixture.runtime().federation, {}, remote_server, asked);
                CHECK(fixture.keys_asked() == std::vector<std::string>{asked, asked});
            }
        }
    }

    GIVEN("a server of the same domain as the silent key server")
    {
        auto fixture = LimitsFixture{};
        auto const own = std::string{"other.example.org"};
        fixture.silent_keys();

        WHEN("it delivers an event under a key that is not answered for")
        {
            CHECK(fixture.ingest(fixture.fillable_with_silent_key(own)) == PduIngestionStatus::deferred);

            THEN("the wait is the time of their domain, and no failure of the server")
            {
                auto const seen = homeserver::PduRecoveryLedger::process().view(own, std::chrono::steady_clock::now());
                CHECK(seen.used >= std::chrono::milliseconds{2900});
                CHECK(!seen.failed);
            }
        }
    }
}

SCENARIO("The server of a PDU's own sender takes the retained PDU over, with all its attempts",
         "[pdu_ingestion][pdu_recovery][deferred_pdu][security]")
{
    GIVEN("a PDU that another server sent first, whose history that server says it does not have")
    {
        auto fixture = LimitsFixture{};
        auto const author = std::string{remote_server};
        auto const other = std::string{"evil.example"};
        auto const pdu = fixture.fillable(author);
        std::ignore = fixture.unfillable(other); // makes it reachable
        auto const parent = std::exchange(fixture.servers().parents()[pdu.event_id], "{}");
        auto sent_by_other = pdu;
        sent_by_other.origin = other;
        REQUIRE(fixture.ingest(sent_by_other) == PduIngestionStatus::deferred);
        // The author's server cannot be asked at once: its request has no time left.
        auto const send_while_busy = [&fixture](InboundPduEnvelope const& sent) {
            auto const spent = homeserver::PduRecoveryScope{homeserver::PduRecoveryScope::Work::inbound_request,
                                                            std::chrono::steady_clock::now()};
            REQUIRE(fixture.ingest(sent) == PduIngestionStatus::deferred);
        };

        WHEN("most of its attempts are used up, and then the author's server sends it")
        {
            for (auto count = 0; count < 9; ++count)
            {
                fixture.runtime().deferred_pdu_next_attempt.clear();
                fixture.retry();
            }
            auto const before = tests::require_value(fixture.retained(pdu.event_id));
            REQUIRE(before.attempts == 9U);
            send_while_busy(pdu);
            auto const taken_over = fixture.retained(pdu.event_id);

            THEN("it is asked of that server, with all its attempts and the time it was first received")
            {
                auto const& row = tests::require_value(taken_over);
                CHECK(row.origin == author);
                CHECK(row.attempts == 0U);
                CHECK(row.received_at_ms == before.received_at_ms);
            }

            THEN("the other server cannot take it back, and it is placed")
            {
                send_while_busy(sent_by_other);
                auto const row = tests::require_value(fixture.retained(pdu.event_id));
                CHECK(row.origin == author);
                fixture.servers().parents()[pdu.event_id] = parent;
                fixture.retry();
                CHECK(fixture.stored(pdu.event_id));
            }
        }

        WHEN("the author's server sends it while the other one is being asked")
        {
            fixture.servers().held().insert(pdu.event_id);
            fixture.runtime().deferred_pdu_next_attempt.clear();
            auto const asked = fixture.servers().asked().size();
            auto threads = tests::JoiningThreads{};
            auto const release = ReleaseOnExit{fixture.servers()};
            threads.emplace_back([&fixture] {
                fixture.retry();
            });
            REQUIRE(fixture.servers().wait_until_asked(asked + 1U));
            send_while_busy(pdu);
            fixture.servers().release();
            threads.join();

            THEN("the author's server is asked at once, and only that is one of its attempts")
            {
                CHECK(fixture.servers().asked().size() == asked + 2U);
                auto const row = tests::require_value(fixture.retained(pdu.event_id));
                CHECK(row.origin == author);
                CHECK(row.attempts == 1U);
            }
        }
    }
}

SCENARIO("Every name and port of one domain shares one recovery and its time, but not a failure",
         "[pdu_ingestion][pdu_recovery][security]")
{
    GIVEN("a server that let a recovery run out of time")
    {
        auto fixture = LimitsFixture{};
        fixture.runtime().federation.config.backfill_timeout_seconds = 2U;
        auto const silent = fixture.unfillable("evil.example:9001");
        fixture.servers().silent().insert(silent.event_id);
        REQUIRE(fixture.ingest(silent) == PduIngestionStatus::deferred);
        REQUIRE(fixture.servers().asked().size() == 1U);

        WHEN("other names of its domain send a PDU with a gap, and the retry job runs")
        {
            auto const renamed = fixture.ingest(fixture.unfillable("evil.example:9002"));
            auto const below = fixture.ingest(fixture.unfillable("a.EVIL.example"));
            fixture.retry();

            THEN("each is retained and asked in its turn with the retry job, and only the silent name is passed over")
            {
                CHECK(renamed == PduIngestionStatus::deferred);
                CHECK(below == PduIngestionStatus::deferred);
                CHECK(fixture.servers().asked().size() == 3U);
                auto const row = tests::require_value(fixture.retained(silent.event_id));
                CHECK(row.attempts == 0U);
                auto const& rows = fixture.runtime().database.persistent_store.deferred_pdus;
                CHECK(std::ranges::count(rows, std::uint32_t{1U}, &database::PersistentDeferredPdu::attempts) == 2);
            }
        }

        WHEN("what one of its retained PDUs missed arrives from elsewhere, and the retry job runs")
        {
            auto const waiting = fixture.fillable("evil.example:9001");
            auto const parent_json = fixture.servers().parents().at(waiting.event_id);
            REQUIRE(fixture.ingest(waiting) == PduIngestionStatus::deferred);
            auto parent = federation::parse_inbound_pdu_envelope(parent_json, room_version);
            auto elsewhere = tests::require_value(std::move(parent));
            elsewhere.origin = "other.example";
            REQUIRE(fixture.ingest(elsewhere) == PduIngestionStatus::accepted);
            fixture.retry();

            THEN("the PDU is placed although its server may not be asked now")
            {
                CHECK(fixture.stored(waiting.event_id));
                CHECK(fixture.servers().asked().size() == 1U);
            }
        }
    }
}

SCENARIO("Retained PDUs that expire together do not hold the server up", "[pdu_recovery][deferred_pdu][security]")
{
    GIVEN("200 retained PDUs that are all too old")
    {
        auto fixture = LimitsFixture{};
        auto& store = fixture.runtime().database.persistent_store;
        constexpr auto count = std::size_t{200U};
        for (auto number = std::size_t{0U}; number < count; ++number)
        {
            auto const pdu = fixture.unfillable("old" + std::to_string(number) + ".example");
            REQUIRE(database::upsert_deferred_pdu(store, {pdu.event_id, pdu.room_id, pdu.origin, pdu.json, 1, 0U}) ==
                    database::DeferredPduUpsert::inserted);
        }

        WHEN("the retry job drops them while another thread needs the server's lock")
        {
            auto finished = std::atomic<bool>{false};
            auto seen_between = std::size_t{0U};
            auto threads = tests::JoiningThreads{};
            threads.emplace_back([&] {
                while (!finished.load())
                {
                    auto const guard = homeserver::RuntimeLock{fixture.runtime().mutex};
                    auto const left = store.deferred_pdus.size();
                    seen_between += left > 0U && left < count ? 1U : 0U;
                }
            });
            fixture.retry();
            finished.store(true);
            threads.join();

            THEN("all are gone, and the other thread got the lock before the last one was")
            {
                CHECK(store.deferred_pdus.empty());
                CHECK(seen_between > 0U);
            }
        }
    }
}

SCENARIO("A silent server does not keep the others that share its account from being served",
         "[pdu_ingestion][pdu_recovery][deferred_pdu][security]")
{
    GIVEN("four servers of different owners under a suffix the table does not know, one of which is silent")
    {
        auto fixture = LimitsFixture{};
        // One second keeps the wait for the silent server short.
        fixture.runtime().federation.config.backfill_timeout_seconds = 1U;
        auto const silent = fixture.unfillable("silent.com.es");
        fixture.servers().silent().insert(silent.event_id);
        REQUIRE(fixture.ingest(silent) == PduIngestionStatus::deferred);
        // The wait in vain makes the account costly for names that have not answered, so no request recovers for them.
        // The PDUs below are therefore retained, and only the retry job fills their gaps.
        auto pdus = std::vector<InboundPduEnvelope>{};
        for (auto const* origin : {"a.com.es", "b.com.es", "c.com.es"})
        {
            pdus.push_back(fixture.fillable(origin));
            REQUIRE(fixture.ingest(pdus.back()) == PduIngestionStatus::deferred);
        }

        WHEN("the retry job runs once")
        {
            fixture.retry();

            THEN("the gaps of the three that answer are filled, and the silent one is not asked again yet")
            {
                CHECK(std::ranges::all_of(pdus, [&fixture](InboundPduEnvelope const& pdu) {
                    return fixture.stored(pdu.event_id);
                }));
                // The silent name is paused, but a pause never covers its account, so the other three still have their
                // turns.
                auto const row = tests::require_value(fixture.retained(silent.event_id));
                CHECK(row.attempts == 0U);
            }
        }
    }

    GIVEN("a server that has answered, and retained PDUs of many silent neighbours that are older than its own")
    {
        auto fixture = LimitsFixture{};
        fixture.runtime().federation.config.backfill_timeout_seconds = 1U;
        REQUIRE(fixture.ingest(fixture.fillable("a.com.es")) == PduIngestionStatus::accepted);
        auto const send_without_time = [&fixture](InboundPduEnvelope const& pdu) {
            // A request with no time left gets no place, so the PDU is retained and nothing is learnt about its server.
            auto const spent = homeserver::PduRecoveryScope{homeserver::PduRecoveryScope::Work::inbound_request,
                                                            std::chrono::steady_clock::now()};
            REQUIRE(fixture.ingest(pdu) == PduIngestionStatus::deferred);
        };
        for (auto number = 0; number < 5; ++number)
        {
            auto const pdu = fixture.unfillable("silent" + std::to_string(number) + ".com.es");
            fixture.servers().silent().insert(pdu.event_id);
            send_without_time(pdu);
        }
        auto const known = fixture.fillable("a.com.es");
        auto const first_time = fixture.fillable("b.com.es");
        send_without_time(known);
        send_without_time(first_time);
        auto const before = fixture.servers().asked().size();

        WHEN("the retry job runs once")
        {
            fixture.retry();
            auto const asked = fixture.servers().asked();

            THEN("the one that has answered is asked first, and the one that never has right after the older ones")
            {
                REQUIRE(asked.size() == before + 7U);
                CHECK(asked[before] == known.event_id);
                CHECK(asked.back() == first_time.event_id);
                CHECK(fixture.stored(known.event_id));
                CHECK(fixture.stored(first_time.event_id));
            }
        }

        WHEN("the servers of the domain that answer have used up their time, and the retry job runs once")
        {
            using Ledger = homeserver::PduRecoveryLedger;
            auto const now = std::chrono::steady_clock::now();
            auto const more_than_its_time = std::chrono::seconds{30};
            REQUIRE(
                Ledger::process().try_begin("a.com.es", Ledger::Work::inbound_request, 8U, more_than_its_time, now));
            Ledger::process().finish("a.com.es", Ledger::Work::inbound_request, Ledger::Outcome::in_time,
                                     more_than_its_time, now);
            REQUIRE(Ledger::process().view("a.com.es", now).standing == Ledger::Standing::costly);
            fixture.retry();

            THEN("the one that has answered is still asked first")
            {
                REQUIRE(fixture.servers().asked().size() > before);
                CHECK(fixture.servers().asked()[before] == known.event_id);
            }
        }

        WHEN("they have used it up, and a neighbour that never answered has waited for more than ten minutes")
        {
            using Ledger = homeserver::PduRecoveryLedger;
            auto const now = std::chrono::steady_clock::now();
            auto const more_than_its_time = std::chrono::seconds{30};
            REQUIRE(
                Ledger::process().try_begin("a.com.es", Ledger::Work::inbound_request, 8U, more_than_its_time, now));
            Ledger::process().finish("a.com.es", Ledger::Work::inbound_request, Ledger::Outcome::in_time,
                                     more_than_its_time, now);
            auto& rows = fixture.runtime().database.persistent_store.deferred_pdus;
            auto const row = std::ranges::find(rows, first_time.event_id, &database::PersistentDeferredPdu::event_id);
            REQUIRE(row != rows.end());
            // A name that has not answered goes first only when it has waited ten minutes longer than one that has.
            row->received_at_ms -= std::chrono::milliseconds{std::chrono::minutes{11}}.count();
            fixture.retry();

            THEN("the neighbour goes before it, so that it is asked at some time")
            {
                REQUIRE(fixture.servers().asked().size() > before);
                CHECK(fixture.servers().asked()[before] == first_time.event_id);
            }
        }

        WHEN("it has used little, and a neighbour that never answered has waited for more than ten minutes")
        {
            auto& rows = fixture.runtime().database.persistent_store.deferred_pdus;
            auto const row = std::ranges::find(rows, first_time.event_id, &database::PersistentDeferredPdu::event_id);
            REQUIRE(row != rows.end());
            row->received_at_ms -= std::chrono::milliseconds{std::chrono::minutes{11}}.count();
            fixture.retry();

            THEN("the one that has answered is asked first, however long the other has waited")
            {
                REQUIRE(fixture.servers().asked().size() > before);
                CHECK(fixture.servers().asked()[before] == known.event_id);
            }
        }

        WHEN("it sends a PDU with a gap after the neighbours have been asked in vain")
        {
            fixture.retry();
            auto const status = fixture.ingest(fixture.fillable("a.com.es"));

            THEN("the gap is filled at once")
            {
                CHECK(status == PduIngestionStatus::accepted);
            }
        }
    }
}

SCENARIO("The retry job looks for a PDU whose recovery failed at least as often as its first back-off",
         "[pdu_ingestion][pdu_recovery][deferred_pdu]")
{
    GIVEN("a server with nothing retained")
    {
        auto fixture = LimitsFixture{};

        WHEN("a thread of the retry job has nothing to do")
        {
            auto const delay = homeserver::DeferredPduRetryJob::run_once(fixture.runtime(), homeserver::StopFlag{});

            THEN("it sleeps no longer than a PDU retained meanwhile has to wait")
            {
                CHECK(delay <= homeserver::deferred_pdu_initial_backoff);
            }
        }
    }
}

SCENARIO("A key that a recovery could not wait for is fetched outside it, and the PDU's next try finds it",
         "[pdu_ingestion][pdu_recovery][deferred_pdu][security]")
{
    GIVEN("an author whose key server needs four seconds")
    {
        auto fixture = LimitsFixture{};
        fixture.slow_keys();
        auto const pdu = fixture.fillable_with_silent_key("honest.example");
        auto const look_up = [&fixture] {
            std::ignore = homeserver::look_up_waiting_keys(fixture.runtime(), homeserver::StopFlag{});
        };

        WHEN("a PDU arrives whose history needs a new key of it, and the queued lookups are made")
        {
            REQUIRE(fixture.ingest(pdu) == PduIngestionStatus::deferred);
            // The recovery waits for less than the four seconds the key server needs, so this first lookup finds
            // nothing.
            REQUIRE(fixture.keys_asked().size() == 1U);
            auto wakes = 0;
            fixture.runtime().deferred_pdu_retry_wake = [&wakes] {
                ++wakes;
            };
            look_up();
            fixture.runtime().deferred_pdu_retry_wake = nullptr;
            fixture.retry();

            THEN("the retry job is woken, and it places the PDU, with one lookup more")
            {
                CHECK(wakes == 1);
                CHECK(fixture.stored(pdu.event_id));
                CHECK(fixture.keys_asked().size() == 2U);
                CHECK(federation::RecoveryKeyQueue::process().size() == 0U);
            }
        }

        WHEN("its silent neighbours have used up what their domain may cost the recoveries")
        {
            auto& servers = federation::RecoveryKeyServers::process();
            for (auto number = 0; number < 5; ++number)
            {
                servers.finish("evil" + std::to_string(number) + ".example.org",
                               federation::RecoveryKeyServers::Outcome::timed_out,
                               federation::RecoveryKeyServers::longest_wait, std::chrono::steady_clock::now());
            }
            // Nothing is stored of this one, unlike of the author's server.
            REQUIRE(servers.try_begin("honest.example.org", std::chrono::steady_clock::now()) ==
                    federation::RecoveryKeyServers::Decision::used_up);
            auto const status = fixture.ingest(pdu);

            THEN("a server whose key is stored is asked all the same")
            {
                CHECK(status == PduIngestionStatus::deferred);
                CHECK(fixture.keys_asked().size() == 1U);
            }
        }

        WHEN("the server is stopped while two names wait")
        {
            auto stop = homeserver::StopFlag{};
            auto const slow = std::exchange(fixture.runtime().federation.remote_key_resolver, {});
            // The stop is requested in the middle of the first lookup, as a shutdown during it would be.
            fixture.runtime().federation.remote_key_resolver = [&stop, &slow](std::string_view server,
                                                                              std::string_view key_id) {
                stop.request_stop();
                return slow(server, key_id);
            };
            auto const now = std::chrono::steady_clock::now();
            federation::RecoveryKeyQueue::process().push(remote_server, "ed25519:n1", "honest.example", now);
            federation::RecoveryKeyQueue::process().push("other.example", "ed25519:n1", "honest.example", now);
            std::ignore = homeserver::look_up_waiting_keys(fixture.runtime(), stop);

            THEN("no lookup starts after the one that was running")
            {
                CHECK(fixture.keys_asked().size() == 1U);
                CHECK(federation::RecoveryKeyQueue::process().size() == 1U);
            }
        }
    }

    GIVEN("a server that may resolve two unknown keys in a minute, and a key server that is paused")
    {
        auto fixture = LimitsFixture{};
        fixture.runtime().federation.config.key_resolution_per_ip_rate = {2U, 60U};
        fixture.slow_keys();
        auto& servers = federation::RecoveryKeyServers::process();
        servers.finish(remote_server, federation::RecoveryKeyServers::Outcome::timed_out,
                       federation::RecoveryKeyServers::longest_wait, std::chrono::steady_clock::now());

        WHEN("three recoveries need a key of it, and then the pause ends")
        {
            for (auto count = 0; count < 3; ++count)
            {
                REQUIRE(fixture.ingest(fixture.fillable_with_silent_key("honest.example")) ==
                        PduIngestionStatus::deferred);
            }
            CHECK(fixture.keys_asked().empty());
            servers.answered(remote_server, std::chrono::steady_clock::now());
            REQUIRE(fixture.ingest(fixture.fillable_with_silent_key("honest.example")) == PduIngestionStatus::deferred);

            THEN("the refused lookups have used nothing of that budget")
            {
                CHECK(fixture.keys_asked().size() == 1U);
            }
        }
    }

    GIVEN("a key server that never answers")
    {
        auto fixture = LimitsFixture{};
        fixture.silent_keys();
        auto& queue = federation::RecoveryKeyQueue::process();

        WHEN("a recovery has met it, and the queued lookups are made without waiting for their time")
        {
            REQUIRE(fixture.ingest(fixture.fillable_with_silent_key("honest.example")) == PduIngestionStatus::deferred);
            REQUIRE(queue.size() == 1U);
            fixture.runtime().federation.remote_key_resolver = [&fixture](std::string_view, std::string_view key_id) {
                fixture.keys_asked().emplace_back(key_id);
                return std::optional<federation::FederationRemoteRuntime>{};
            };
            std::ignore = homeserver::look_up_waiting_keys(fixture.runtime(), homeserver::StopFlag{});
            REQUIRE(fixture.ingest(fixture.fillable_with_silent_key("honest.example")) == PduIngestionStatus::deferred);

            THEN("it was asked once more, and is not queued again in its pause")
            {
                CHECK(fixture.keys_asked().size() == 2U);
                CHECK(queue.size() == 0U);
            }
        }

        WHEN("a name that no recovery has asked is looked up from the queue, and found to be silent")
        {
            queue.push("new.example", "ed25519:n1", "honest.example", std::chrono::steady_clock::now());
            fixture.runtime().federation.remote_key_resolver = [](std::string_view, std::string_view) {
                return std::optional<federation::FederationRemoteRuntime>{};
            };
            std::ignore = homeserver::look_up_waiting_keys(fixture.runtime(), homeserver::StopFlag{});

            THEN("no recovery waits for it in its pause")
            {
                CHECK(federation::RecoveryKeyServers::process().try_begin("new.example",
                                                                          std::chrono::steady_clock::now()) ==
                      federation::RecoveryKeyServers::Decision::paused);
            }
        }

        WHEN("a name is looked up from the queue whose .well-known does not answer in time")
        {
            fixture.runtime().federation.config.remote_timeout_seconds = 42U;
            queue.push("new.example", "ed25519:n1", "honest.example", std::chrono::steady_clock::now());
            auto for_well_known = std::vector<std::chrono::seconds>{};
            auto in_all = std::vector<std::chrono::seconds>{};
            fixture.runtime().federation.remote_key_resolver = [&](std::string_view, std::string_view) {
                using Scope = federation::RecoveryKeyScope;
                for_well_known.push_back(Scope::well_known_wait());
                in_all.push_back(std::chrono::round<std::chrono::seconds>(Scope::lookup_deadline().value() -
                                                                          std::chrono::steady_clock::now()));
                Scope::note_well_known_ran_out();
                return std::optional<federation::FederationRemoteRuntime>{};
            };
            std::ignore = homeserver::look_up_waiting_keys(fixture.runtime(), homeserver::StopFlag{});

            // ADR-0941. With less for .well-known a server that delegates is looked for in the wrong place, and with
            // less for the key a slow server whose port 443 drops packets is given up.
            THEN("its second lookup has the remote timeout for .well-known, and again for the key")
            {
                CHECK(for_well_known == std::vector{std::chrono::seconds{5}, std::chrono::seconds{42}});
                CHECK(in_all == std::vector{std::chrono::seconds{10}, std::chrono::seconds{84}});
                CHECK(queue.size() == 0U);
            }
        }

        WHEN("a lookup from the queue throws")
        {
            queue.push("new.example", "ed25519:n1", "honest.example", std::chrono::steady_clock::now());
            fixture.runtime().federation.remote_key_resolver =
                [](std::string_view, std::string_view) -> std::optional<federation::FederationRemoteRuntime> {
                throw std::runtime_error{"no memory"};
            };

            THEN("the name does not stay in the queue as one that is asked for ever")
            {
                CHECK_THROWS_AS(homeserver::look_up_waiting_keys(fixture.runtime(), homeserver::StopFlag{}),
                                std::runtime_error);
                CHECK(queue.size() == 0U);
            }
        }
    }

    GIVEN("a server that may resolve one unknown key in a minute, which a recovery has used")
    {
        auto fixture = LimitsFixture{};
        fixture.runtime().federation.config.key_resolution_per_ip_rate = {1U, 60U};
        fixture.runtime().federation.remote_key_resolver = [&fixture](std::string_view, std::string_view key_id) {
            fixture.keys_asked().emplace_back(key_id);
            return std::optional<federation::FederationRemoteRuntime>{};
        };
        std::ignore = federation::resolve_verification_key(fixture.runtime().federation, {}, "a.example", "ed25519:a");
        REQUIRE(federation::resolve_verification_key(fixture.runtime().federation, {}, "b.example", "ed25519:b")
                    .locally_denied);

        WHEN("a name waits in the queue, and the queued lookups are made")
        {
            federation::RecoveryKeyQueue::process().push("c.example", "ed25519:c", "honest.example",
                                                         std::chrono::steady_clock::now());
            std::ignore = homeserver::look_up_waiting_keys(fixture.runtime(), homeserver::StopFlag{});

            THEN("it is made: the queue has a budget of its own")
            {
                CHECK(fixture.keys_asked() == std::vector<std::string>{"ed25519:a", "ed25519:c"});
            }
        }
    }

    GIVEN("a retry job")
    {
        auto fixture = LimitsFixture{};
        auto& queue = federation::RecoveryKeyQueue::process();
        auto job = homeserver::DeferredPduRetryJob{fixture.runtime()};

        WHEN("it starts and stops")
        {
            REQUIRE(job.start());
            auto const while_running = queue.has_wake();
            job.stop();

            THEN("a name queued after that wakes no thread of it")
            {
                CHECK(while_running);
                CHECK(!queue.has_wake());
            }
        }
    }
}

SCENARIO("One domain that delivers events of ever new names leaves room for the lookups of the others",
         "[pdu_ingestion][pdu_recovery][deferred_pdu][security]")
{
    GIVEN("a server that may resolve four unknown keys in a minute")
    {
        auto fixture = LimitsFixture{};
        fixture.runtime().federation.config.key_resolution_per_ip_rate = {4U, 60U};
        auto const genuine = fixture.runtime().federation.remote_key_resolver;
        auto const has_keys = std::make_shared<bool>(false);
        fixture.runtime().federation.remote_key_resolver =
            [&fixture, genuine,
             has_keys](std::string_view server,
                       std::string_view key_id) -> std::optional<federation::FederationRemoteRuntime> {
            fixture.keys_asked().emplace_back(key_id);
            auto found = *has_keys ? genuine(server, remote_key_id) : std::nullopt;
            if (found.has_value())
            {
                found->signing_key.key_id = key_id;
            }
            return found;
        };
        // Sends events of ever new names. How many had which outcome.
        auto const send_new_names = [&fixture](int count) {
            auto statuses = std::map<PduIngestionStatus, int>{};
            for (auto number = 0; number < count; ++number)
            {
                ++statuses[fixture.ingest(
                    fixture.fillable_with_silent_key("m" + std::to_string(number) + ".evil.example"))];
            }
            return statuses;
        };
        // Its parent is held back until the budget is used.
        auto const waiting = fixture.fillable_with_silent_key("m0.evil.example");
        auto const parent = std::exchange(fixture.servers().parents()[waiting.event_id], "{}");
        REQUIRE(fixture.ingest(waiting) == PduIngestionStatus::deferred);
        // Nobody else asks yet, so the domain has the whole budget.
        REQUIRE(send_new_names(5) ==
                std::map{
                    std::pair{PduIngestionStatus::deferred,        4},
                    std::pair{PduIngestionStatus::main_overloaded, 1}
        });

        WHEN("another domain sends a PDU whose history needs a key that can be had, and again in the next window")
        {
            auto const pdu = fixture.fillable_with_silent_key("honest.example");
            auto const in_this_window = fixture.ingest(pdu);
            auto& buckets = fixture.runtime().federation.key_resolution_buckets;
            REQUIRE(buckets.size() == 1U);
            buckets.front().window_start -= std::chrono::minutes{1};
            auto const statuses = send_new_names(5);
            *has_keys = true;
            auto const in_the_next = fixture.ingest(pdu);

            THEN("it is accepted there, because the first domain has only two of the four lookups")
            {
                CHECK(in_this_window == PduIngestionStatus::main_overloaded);
                CHECK(statuses == std::map{
                                      std::pair{PduIngestionStatus::deferred,        2},
                                      std::pair{PduIngestionStatus::main_overloaded, 3}
                });
                CHECK(in_the_next == PduIngestionStatus::accepted);
                CHECK(fixture.keys_asked().size() == 7U);
            }
        }

        WHEN("a retained PDU of the first domain is retried")
        {
            fixture.servers().parents()[waiting.event_id] = parent;
            fixture.runtime().deferred_pdu_next_attempt.clear();
            auto& rows = fixture.runtime().database.persistent_store.deferred_pdus;
            auto const row = std::ranges::find(rows, waiting.event_id, &database::PersistentDeferredPdu::event_id);
            REQUIRE(row != rows.end());
            row->received_at_ms -= std::chrono::milliseconds{std::chrono::minutes{10}}.count();
            auto const before = fixture.servers().asked().size();
            fixture.retry();
            auto const now = std::chrono::steady_clock::now();

            THEN("the refusal is not one of its attempts, and it waits as long again as it has been kept")
            {
                auto const asked = fixture.servers().asked();
                CHECK(std::ranges::count(asked.begin() + static_cast<std::ptrdiff_t>(before), asked.end(),
                                         waiting.event_id) == 1);
                CHECK(fixture.keys_asked().size() == 4U);
                auto const kept = tests::require_value(fixture.retained(waiting.event_id));
                CHECK(kept.attempts == 0U);
                auto const next = fixture.runtime().deferred_pdu_next_attempt.at(waiting.event_id);
                CHECK(next > now + std::chrono::minutes{9});
                CHECK(next < now + std::chrono::minutes{11});
            }
        }
    }
}

SCENARIO("Silent servers hold up only their own retries", "[pdu_ingestion][pdu_recovery][deferred_pdu][security]")
{
    GIVEN("retained PDUs of five servers that hold every fetch, and one of a server that answers")
    {
        auto fixture = LimitsFixture{};
        auto const honest = fixture.fillable("honest.example");
        auto const parent = std::exchange(fixture.servers().parents()[honest.event_id], "{}");
        auto held = std::vector<std::string>{};
        for (auto number = 0; number < 5; ++number)
        {
            // Their recoveries were cut off before, so nothing speaks for them.
            auto const pdu = fixture.unfillable("silent" + std::to_string(number) + ".example");
            auto const spent = homeserver::PduRecoveryScope{homeserver::PduRecoveryScope::Work::inbound_request,
                                                            std::chrono::steady_clock::now()};
            REQUIRE(fixture.ingest(pdu) == PduIngestionStatus::deferred);
            held.push_back(pdu.event_id);
        }
        REQUIRE(fixture.ingest(honest) == PduIngestionStatus::deferred);
        fixture.servers().parents()[honest.event_id] = parent;
        fixture.servers().held().insert(held.begin(), held.end());
        auto const asked_before = fixture.servers().asked().size();
        auto job = homeserver::DeferredPduRetryJob{fixture.runtime()};
        auto const release = ReleaseOnExit{fixture.servers()};

        WHEN("the retry job runs")
        {
            REQUIRE(job.start());
            REQUIRE(fixture.servers().wait_until_asked(asked_before + 3U));

            THEN("the PDU of the server that answers is placed while the others are still held")
            {
                CHECK(eventually([&] {
                    auto const guard = homeserver::RuntimeLock{fixture.runtime().mutex};
                    return fixture.stored(honest.event_id);
                }));
                CHECK(fixture.servers().asked().size() == asked_before + 3U); // it and two silent ones
            }
        }
    }
}

SCENARIO("A retry whose answer this server has no memory to read is not an attempt of the PDU",
         "[pdu_ingestion][pdu_recovery][deferred_pdu][memory-gate]")
{
    GIVEN("a retained PDU whose history comes in an answer that needs a permit to be read")
    {
        auto fixture = LimitsFixture{};
        auto const pdu = fixture.fillable("honest.example");
        auto const parent = std::exchange(fixture.servers().parents()[pdu.event_id], "{}");
        REQUIRE(fixture.ingest(pdu) == PduIngestionStatus::deferred);
        // The body becomes {"events":[<parent>],"pad":["xxx..."]}.
        fixture.servers().parents()[pdu.event_id] =
            parent + R"(],"pad":[")" + std::string(std::size_t{6U} * 1024U * 1024U, 'x') + "\"";
        fixture.runtime().deferred_pdu_next_attempt.clear();
        auto others = std::optional<core::ParseMemoryPermit>{};
        REQUIRE(tests::take_free_parse_memory(others));

        WHEN("it is retried while other documents hold the memory, and again when it is free")
        {
            fixture.retry();
            auto const refused = fixture.retained(pdu.event_id);
            others.reset();
            fixture.runtime().deferred_pdu_next_attempt.clear();
            fixture.retry();

            THEN("the first try costs it no attempt, and the second places it")
            {
                auto const& row = tests::require_value(refused);
                CHECK(row.attempts == 0U);
                CHECK(fixture.stored(pdu.event_id));
            }
        }
    }
}

namespace
{

// A server without a delegation, whose port 443 drops packets: the request for .well-known lasts as long as it may.
class DropsPort443 final : public federation::ServerDiscoveryNetwork
{
public:
    explicit DropsPort443(std::size_t& well_known_requests)
        : m_well_known_requests{well_known_requests}
    {
    }
    [[nodiscard]] auto fetch_well_known(std::string_view /*server_name*/,
                                        std::uint32_t timeout_seconds) -> federation::WellKnownServerResult override
    {
        ++m_well_known_requests;
        std::this_thread::sleep_for(std::chrono::seconds{timeout_seconds});
        return {false, false, {}, "timed out"};
    }
    [[nodiscard]] auto lookup_srv(std::string_view /*service_name*/) -> std::vector<federation::SrvRecord> override
    {
        return {};
    }
    [[nodiscard]] auto lookup_addresses(std::string_view /*host*/,
                                        std::uint16_t /*port*/) -> federation::ResolvedAddressSet override
    {
        return {true, {"203.0.113.20"}, {}};
    }

private:
    std::size_t& m_well_known_requests;
};

} // namespace

// ADR-0928. Every request of a recovery used to wait again, so a gap that takes several was never filled.
SCENARIO("A gap that takes many requests is filled by a server that drops packets on port 443",
         "[pdu_ingestion][pdu_recovery][discovery-cache][adr-0928]")
{
    GIVEN("a PDU of such a server with eight missing parents, each to be asked for by itself")
    {
        auto well_known_requests = std::size_t{0U};
        // Outlives the runtime, which may refer to it.
        auto replaced_network = std::unique_ptr<federation::ServerDiscoveryNetwork>{};
        auto fixture = LimitsFixture{};
        auto& runtime = fixture.runtime();
        auto const pdu = fixture.fillable_one_by_one("honest.example", 8U);
        runtime.test_forced_outbound_resolution.clear();
        runtime.cached_discovery.reset();
        replaced_network =
            std::exchange(runtime.discovery_network, std::make_unique<DropsPort443>(well_known_requests));
        runtime.cached_discovery =
            std::make_unique<federation::CachedServerDiscovery>(*runtime.discovery_network, 60000U, [] {
                return std::uint64_t{1U};
            });

        WHEN("it arrives")
        {
            auto const status = fixture.ingest(pdu);

            THEN("it is placed at once, and the recovery waited for .well-known one time")
            {
                CHECK(status == PduIngestionStatus::accepted);
                CHECK(well_known_requests == 1U);
            }
        }
    }
}
