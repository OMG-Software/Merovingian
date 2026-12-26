// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// Security audit run-1 (ADR-0974): an administrator's quarantine or removal of a remote file lasts until an
// administrator ends it. The copy that the decision was made on may expire, be evicted or never be cached.

#include "../support/AdminSecondFactor.hpp"
#include "../support/MasterKey.hpp"
#include "../support/RegistrationToken.hpp"
#include "../support/ScopedThreadJoin.hpp"
#include "../support/TempDirectory.hpp"
#include "../support/TlsMockServer.hpp"
#include "../support/TlsTestCertificate.hpp"
#include "BoundedConnect.hpp"
#include "merovingian/core/SocketHandle.hpp"
#include "merovingian/homeserver/AuthService.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/LocalHttpRouter.hpp"

#include <arpa/inet.h>
#include <catch2/catch_test_macros.hpp>
#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace
{

namespace hs = merovingian::homeserver;
namespace tls_mock = merovingian::tests::tls_mock;

[[nodiscard]] auto sample_png() -> std::string
{
    constexpr std::array<unsigned char, 81U> bytes{
        137, 80,  78,  71,  13,  10, 26, 10,  0,   0,   0,   13,  73, 72,  68,  82,  0,  0,  0,  8,   0,
        0,   0,   8,   8,   6,   0,  0,  0,   196, 15,  190, 139, 0,  0,   0,   24,  73, 68, 65, 84,  120,
        156, 99,  248, 207, 192, 0,  66, 255, 113, 209, 12,  248, 36, 193, 244, 176, 48, 1,  0,  131, 23,
        127, 129, 6,   228, 109, 45, 0,  0,   0,   0,   73,  69,  78, 68,  174, 66,  96, 130};
    return {reinterpret_cast<char const*>(bytes.data()), bytes.size()};
}

[[nodiscard]] auto media_response(std::string const& payload) -> std::string
{
    auto const multipart = std::string{"--audit-boundary\r\nContent-Type: application/json\r\n\r\n{}\r\n"
                                       "--audit-boundary\r\nContent-Type: image/png\r\n\r\n"} +
                           payload + "\r\n--audit-boundary--\r\n";
    return std::string{"HTTP/1.1 200 OK\r\nContent-Type: multipart/mixed; "
                       "boundary=audit-boundary\r\nConnection: close\r\nContent-Length: "} +
           std::to_string(multipart.size()) + "\r\n\r\n" + multipart;
}

// Connects to `port` and closes at once, so a mock server still waiting in
// accept() for a request that never comes finishes its loop promptly.
auto release_waiting_acceptor(std::uint16_t port) -> void
{
    auto const fd = merovingian::core::SocketHandle{::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)};
    if (!fd.valid())
    {
        return;
    }
    auto address = ::sockaddr_in{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    std::ignore = merovingian::tests::connect_within(fd.native_handle(), *reinterpret_cast<::sockaddr const*>(&address),
                                                     sizeof(address));
}

struct CacheSettings final
{
    std::string fetch_policy{"allow"};
    std::uint32_t ttl_seconds{86400U};
    std::uint64_t max_entries{1024U};
};

[[nodiscard]] auto sqlite_remote_media_config(std::filesystem::path const& path, CacheSettings const& settings)
    -> merovingian::config::Config
{
    auto security = merovingian::config::SecurityConfig{};
    security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
    merovingian::tests::enable_token_registration(security);
    security.media.remote_fetch_enabled = true;
    security.media.remote_fetch_media_policy = settings.fetch_policy;
    security.media.remote_media_cache_ttl_seconds = settings.ttl_seconds;
    security.media.remote_media_cache_max_entries = settings.max_entries;
    auto database = merovingian::config::DatabaseConfig{};
    database.backend = merovingian::config::DatabaseBackend::sqlite;
    database.sqlite_path = path.string();
    return {
        merovingian::config::ServerConfig{},           merovingian::config::ListenersConfig{},  database, security,
        merovingian::config::ClientRateLimitsConfig{}, merovingian::config::LogModulesConfig{},
    };
}

// A real HTTPS origin standing in for peer.example.org.
struct Origin final
{
    merovingian::tests::tls_mock::TlsTestCertificate certificate{
        merovingian::tests::tls_mock::write_test_tls_certificate()};
    merovingian::homeserver::TlsServerContextResult tls{
        merovingian::homeserver::make_tls_server_context(certificate.certificate_file, certificate.private_key_file)};
    merovingian::net::TcpAcceptor acceptor{};
};

[[nodiscard]] auto database_path() -> std::filesystem::path
{
    auto const now = std::chrono::steady_clock::now().time_since_epoch().count();
    return merovingian::tests::temporary_directory() / ("merovingian-remote-moderation-" + std::to_string(now) + ".db");
}

// Points a started server at `origin` and returns an administrator's token. The runtime is prepared in place: its wired
// callbacks capture its address, so it must never be moved.
[[nodiscard]] auto prepare(hs::ClientServerRuntime& runtime, Origin const& origin, bool first_start) -> std::string
{
    runtime.homeserver.media_repository.config.private_address_fetches_blocked = false;
    runtime.rate_limit_engine.reset();
    if (first_start)
    {
        REQUIRE(hs::bootstrap_admin_user(runtime.homeserver, "admin", "CorrectHorse7!").ok);
    }
    auto const login = hs::login_local_user_by_id(runtime.homeserver, "@admin:example.org", "ADMIN");
    REQUIRE(login.ok);
    merovingian::tests::step_up_admin_token_on_runtime(runtime.homeserver, login.value);
    runtime.homeserver.test_forced_outbound_resolution["peer.example.org"] = {
        "localhost", origin.acceptor.bound_port(), {"127.0.0.1"}, origin.certificate.certificate_pem};
    return login.value;
}

[[nodiscard]] auto fetch(hs::ClientServerRuntime& runtime, std::string const& token, std::string_view media_id,
                         std::string_view server = "peer.example.org") -> std::uint16_t
{
    return hs::handle_client_server_request(
               runtime, {"GET",
                         "/_matrix/client/v1/media/download/" + std::string{server} + "/" + std::string{media_id},
                         token,
                         {}})
        .response.status;
}

[[nodiscard]] auto fetch_thumbnail(hs::ClientServerRuntime& runtime, std::string const& token,
                                   std::string_view media_id) -> std::uint16_t
{
    return hs::handle_client_server_request(runtime, {"GET",
                                                      "/_matrix/client/v1/media/thumbnail/peer.example.org/" +
                                                          std::string{media_id} + "?width=8&height=8",
                                                      token,
                                                      {}})
        .response.status;
}

// The ID of the stored copy of a remote file, which the operator routes take.
[[nodiscard]] auto copy_of(hs::ClientServerRuntime const& runtime, std::string_view media_id) -> std::string
{
    for (auto const& row : runtime.homeserver.database.persistent_store.remote_media)
    {
        if (row.media_id == media_id)
        {
            return row.local_media_id;
        }
    }
    return {};
}

[[nodiscard]] auto moderate(hs::ClientServerRuntime& runtime, std::string const& token, std::string_view action,
                            std::string const& local_media_id) -> std::uint16_t
{
    return hs::handle_local_http_request(
               runtime.homeserver, {"POST", "/_merovingian/admin/media/" + std::string{action} + "/" + local_media_id,
                                    token, action == "release" ? "" : "abuse"})
        .status;
}

[[nodiscard]] auto end_decision(hs::ClientServerRuntime& runtime, std::string const& token, std::string_view media_id)
    -> std::uint16_t
{
    return hs::handle_client_server_request(
               runtime,
               {"DELETE",
                "/_matrix/client/v3/admin/safety/policy_rules/remote_media/peer.example.org%2F" + std::string{media_id},
                token,
                {}})
        .response.status;
}

// The lifetime of every cached copy is over.
auto expire_copies(hs::ClientServerRuntime& runtime) -> void
{
    for (auto& entry : runtime.homeserver.media_repository.remote_media_cache)
    {
        entry.expires_at_ms = 0U;
    }
}

// The origin answers `requests` times, each time with the image, until `finish` is called.
struct RunningOrigin final
{
    explicit RunningOrigin(std::size_t requests)
        : m_answers{
              requests, {"/media/download/", media_response(sample_png())}
    }
    {
        REQUIRE(m_origin.tls.ok());
        REQUIRE(m_origin.acceptor.bind("127.0.0.1", 0U).ok);
        m_thread = std::thread{[this] {
            tls_mock::run_path_dispatch_tls_server(m_origin.acceptor, *m_origin.tls.context, m_answers, &m_captured);
        }};
    }

    ~RunningOrigin()
    {
        finish();
    }

    RunningOrigin(RunningOrigin const&) = delete;
    auto operator=(RunningOrigin const&) -> RunningOrigin& = delete;

    auto finish() -> void
    {
        if (m_thread.joinable())
        {
            for (auto unused = std::size_t{0U}; unused < m_answers.size(); ++unused)
            {
                release_waiting_acceptor(m_origin.acceptor.bound_port());
            }
            m_thread.join();
        }
    }

    [[nodiscard]] auto origin() const -> Origin const&
    {
        return m_origin;
    }

    // The requests it was sent.
    [[nodiscard]] auto captured() const -> std::vector<std::string> const&
    {
        return m_captured;
    }

private:
    Origin m_origin{};
    std::vector<std::pair<std::string, std::string>> m_answers;
    std::vector<std::string> m_captured{};
    std::thread m_thread{};
};

} // namespace

SCENARIO("An administrator's decision on a remote file outlives the copy it was made on",
         "[media][remote][security][integration][remote-moderation]")
{
    GIVEN("a remote file that an administrator quarantined, and one that was removed")
    {
        auto peer = RunningOrigin{8U};
        auto const path = database_path();
        auto const config = sqlite_remote_media_config(path, {});
        {
            auto started = hs::start_client_server(config);
            REQUIRE(started.started);
            auto& runtime = started.runtime;
            auto const token = prepare(runtime, peer.origin(), true);
            // Three requests reach the origin here. The cases below count the ones that come after them: a blocked file
            // must not be asked for at all, not only be kept from the user.
            REQUIRE(fetch(runtime, token, "held") == 200U);
            REQUIRE(fetch(runtime, token, "gone") == 200U);
            REQUIRE(fetch(runtime, token, "untouched") == 200U);
            REQUIRE(moderate(runtime, token, "quarantine", copy_of(runtime, "held")) == 200U);
            REQUIRE(moderate(runtime, token, "remove", copy_of(runtime, "gone")) == 200U);
            REQUIRE(fetch(runtime, token, "held") == 451U);
            REQUIRE(fetch(runtime, token, "gone") == 404U);

            WHEN("the lifetime of the copies is over")
            {
                expire_copies(runtime);

                THEN("both stay blocked, as a thumbnail too, and only the untouched file is fetched again")
                {
                    CHECK(fetch(runtime, token, "held") == 451U);
                    CHECK(fetch(runtime, token, "gone") == 404U);
                    CHECK(fetch_thumbnail(runtime, token, "held") == 451U);
                    CHECK(fetch_thumbnail(runtime, token, "gone") == 404U);
                    CHECK(fetch(runtime, token, "untouched") == 200U);
                    peer.finish();
                    CHECK(peer.captured().size() == 4U);
                }
            }

            WHEN("the server is asked under another spelling of the same server name")
            {
                // All of these reach the same server, so none may get round the decision.
                auto const spellings = std::array{
                    "PEER.example.org",  "peer.example.org:8448",  "peer.example.org:08448", "peer.example.org.",
                    "Peer.Example.org.", "peer.example.org.:8448", "peer.example.org.:08448"};
                for (auto const* name : spellings)
                {
                    runtime.homeserver.test_forced_outbound_resolution[name] =
                        runtime.homeserver.test_forced_outbound_resolution["peer.example.org"];
                }

                THEN("the decisions hold for it")
                {
                    CHECK(fetch(runtime, token, "held", "PEER.example.org") == 451U);
                    CHECK(fetch(runtime, token, "held", "peer.example.org:8448") == 451U);
                    CHECK(fetch(runtime, token, "gone", "peer.example.org:8448") == 404U);
                    for (auto const* name : spellings)
                    {
                        INFO(name);
                        CHECK(fetch(runtime, token, "held", name) == 451U);
                        CHECK(fetch(runtime, token, "gone", name) == 404U);
                    }
                    peer.finish();
                    CHECK(peer.captured().size() == 3U);
                }
            }

            WHEN("other files push the copies out")
            {
                runtime.homeserver.media_repository.config.remote_media_cache_max_entries = 1U;
                REQUIRE(fetch(runtime, token, "other") == 200U);
                // No copy is left that could carry the decision, so it has to stand on its own.
                REQUIRE(copy_of(runtime, "held").empty());
                REQUIRE(copy_of(runtime, "gone").empty());

                THEN("both stay blocked, and an administrator can still end the decision")
                {
                    CHECK(fetch(runtime, token, "held") == 451U);
                    CHECK(fetch(runtime, token, "gone") == 404U);
                    CHECK(end_decision(runtime, token, "held") == 200U);
                    CHECK(end_decision(runtime, token, "gone") == 200U);
                    CHECK(fetch(runtime, token, "held") == 200U);
                    CHECK(fetch(runtime, token, "gone") == 200U);
                }
            }

            WHEN("the administrator releases the quarantined file")
            {
                REQUIRE(moderate(runtime, token, "release", copy_of(runtime, "held")) == 200U);

                THEN("it is served, and fetched again after its lifetime")
                {
                    CHECK(fetch(runtime, token, "held") == 200U);
                    expire_copies(runtime);
                    CHECK(fetch(runtime, token, "held") == 200U);
                    peer.finish();
                    CHECK(peer.captured().size() == 4U);
                }
            }

            WHEN("the administrator ends the removal while the removed copy is still on record")
            {
                REQUIRE(end_decision(runtime, token, "gone") == 200U);

                THEN("the file is fetched again at once")
                {
                    CHECK(fetch(runtime, token, "gone") == 200U);
                    CHECK(fetch(runtime, token, "gone") == 200U);
                    peer.finish();
                    CHECK(peer.captured().size() == 4U);
                }
            }
        }

        WHEN("the server restarts and the lifetime of the copies is over")
        {
            // The first server has ended with its scope, so this one knows only what the database holds.
            auto restarted = hs::start_client_server(config);
            REQUIRE(restarted.started);
            auto& runtime = restarted.runtime;
            auto const token = prepare(runtime, peer.origin(), false);
            expire_copies(runtime);

            THEN("both stay blocked")
            {
                CHECK(fetch(runtime, token, "held") == 451U);
                CHECK(fetch(runtime, token, "gone") == 404U);
                peer.finish();
                CHECK(peer.captured().size() == 3U);
            }
        }

        std::filesystem::remove(path);
    }
}

SCENARIO("Decisions on remote files that an earlier version stored only with the copy are kept",
         "[media][remote][security][integration][remote-moderation]")
{
    GIVEN("a database whose moderated copies have no decision of their own")
    {
        auto peer = RunningOrigin{6U};
        auto const path = database_path();
        auto const config = sqlite_remote_media_config(path, {});
        {
            auto started = hs::start_client_server(config);
            REQUIRE(started.started);
            auto& runtime = started.runtime;
            auto const token = prepare(runtime, peer.origin(), true);
            for (auto const* media_id : {"held", "gone", "ended"})
            {
                REQUIRE(fetch(runtime, token, media_id) == 200U);
            }
            REQUIRE(moderate(runtime, token, "quarantine", copy_of(runtime, "held")) == 200U);
            REQUIRE(moderate(runtime, token, "remove", copy_of(runtime, "gone")) == 200U);
            REQUIRE(moderate(runtime, token, "remove", copy_of(runtime, "ended")) == 200U);
            auto& store = runtime.homeserver.database.persistent_store;
            std::ignore = merovingian::database::delete_policy_rule(store, "remote_media:peer.example.org/held");
            std::ignore = merovingian::database::delete_policy_rule(store, "remote_media:peer.example.org/gone");
            std::ignore = end_decision(runtime, token, "ended");
        }

        WHEN("this version starts on it and the lifetime of the copies is over")
        {
            auto restarted = hs::start_client_server(config);
            REQUIRE(restarted.started);
            auto& runtime = restarted.runtime;
            auto const token = prepare(runtime, peer.origin(), false);
            expire_copies(runtime);

            THEN("the decisions hold, and one that an administrator ended does not come back")
            {
                CHECK(fetch(runtime, token, "held") == 451U);
                CHECK(fetch(runtime, token, "gone") == 404U);
                CHECK(fetch(runtime, token, "ended") == 200U);
            }
        }

        std::filesystem::remove(path);
    }
}

// ADR-0982: a version before it kept the port as written and the dot of the DNS root.
SCENARIO("Decisions stored under an earlier form of the server name are still found",
         "[media][remote][security][integration][remote-moderation]")
{
    GIVEN("a database with rules under the names 'peer.example.org.' and 'peer.example.org:08448'")
    {
        auto peer = RunningOrigin{3U};
        auto const path = database_path();
        auto const config = sqlite_remote_media_config(path, {});
        {
            auto started = hs::start_client_server(config);
            REQUIRE(started.started);
            std::ignore = prepare(started.runtime, peer.origin(), true);
            auto& store = started.runtime.homeserver.database.persistent_store;
            for (auto const& [entity, action] : std::array{
                     std::pair{std::string{"peer.example.org./held"},      std::string{"quarantine"}},
                     std::pair{std::string{"peer.example.org:08448/gone"}, std::string{"deny"}      },
                     std::pair{std::string{"peer.example.org/both"},       std::string{"quarantine"}},
                     std::pair{std::string{"peer.example.org./both"},      std::string{"deny"}      }
            })
            {
                REQUIRE(merovingian::database::store_policy_rule(
                    store, {"remote_media:" + entity, "remote_media", entity, action, "abuse"}));
            }
        }

        WHEN("this version starts on it")
        {
            auto restarted = hs::start_client_server(config);
            REQUIRE(restarted.started);
            auto& runtime = restarted.runtime;
            auto const token = prepare(runtime, peer.origin(), false);

            THEN("they hold, a removal before a quarantine, and an administrator ends one under the usual name")
            {
                CHECK(fetch(runtime, token, "held") == 451U);
                CHECK(fetch(runtime, token, "gone") == 404U);
                CHECK(fetch(runtime, token, "both") == 404U);
                CHECK(runtime.homeserver.database.persistent_store.policy_rules.size() == 3U);
                CHECK(end_decision(runtime, token, "held") == 200U);
                CHECK(fetch(runtime, token, "held") == 200U);
            }
        }

        std::filesystem::remove(path);
    }
}

SCENARIO("A decision on a remote file holds without a remote media cache",
         "[media][remote][security][integration][remote-moderation]")
{
    GIVEN("a server that keeps only the latest fetched file, which an administrator quarantined")
    {
        auto peer = RunningOrigin{4U};
        auto const path = database_path();
        auto settings = CacheSettings{};
        settings.max_entries = 0U;
        auto started = hs::start_client_server(sqlite_remote_media_config(path, settings));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = prepare(runtime, peer.origin(), true);
        REQUIRE(fetch(runtime, token, "held") == 200U);
        REQUIRE(moderate(runtime, token, "quarantine", copy_of(runtime, "held")) == 200U);

        WHEN("it is requested again, before and after another file took its place")
        {
            auto const before = fetch(runtime, token, "held");
            auto const other = fetch(runtime, token, "other");
            auto const after = fetch(runtime, token, "held");
            peer.finish();

            THEN("it is refused without a request to its origin")
            {
                CHECK(before == 451U);
                CHECK(other == 200U);
                CHECK(after == 451U);
                CHECK(peer.captured().size() == 2U);
            }
        }

        std::filesystem::remove(path);
    }
}

SCENARIO("A quarantine by the media policy ends with the copy", "[media][remote][integration][remote-moderation]")
{
    GIVEN("a remote file that the media policy, and no administrator, holds")
    {
        auto peer = RunningOrigin{3U};
        auto const path = database_path();
        auto settings = CacheSettings{};
        settings.fetch_policy = "quarantine";
        auto const config = sqlite_remote_media_config(path, settings);
        {
            auto started = hs::start_client_server(config);
            REQUIRE(started.started);
            auto const token = prepare(started.runtime, peer.origin(), true);
            REQUIRE(fetch(started.runtime, token, "file") == 451U);
        }

        WHEN("the operator allows remote files, restarts, and the lifetime of the copy is over")
        {
            auto restarted = hs::start_client_server(sqlite_remote_media_config(path, {}));
            REQUIRE(restarted.started);
            auto const token = prepare(restarted.runtime, peer.origin(), false);
            REQUIRE(fetch(restarted.runtime, token, "file") == 451U);
            expire_copies(restarted.runtime);

            THEN("the file is fetched again and served")
            {
                REQUIRE(fetch(restarted.runtime, token, "file") == 200U);
            }
        }

        std::filesystem::remove(path);
    }
}

SCENARIO("A decision made while the file is being fetched stops the fetched copy",
         "[media][remote][security][integration][remote-moderation]")
{
    GIVEN("a copy whose lifetime is over, and a second fetch that waits for the origin")
    {
        auto const path = database_path();
        auto started = hs::start_client_server(sqlite_remote_media_config(path, {}));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto token = std::string{};
        {
            auto peer = RunningOrigin{1U};
            token = prepare(runtime, peer.origin(), true);
            REQUIRE(fetch(runtime, token, "file") == 200U);
        }
        expire_copies(runtime);
        auto const copy = copy_of(runtime, "file");

        auto slow = Origin{};
        REQUIRE(slow.tls.ok());
        REQUIRE(slow.acceptor.bind("127.0.0.1", 0U).ok);
        runtime.homeserver.test_forced_outbound_resolution["peer.example.org"] = {
            "localhost", slow.acceptor.bound_port(), {"127.0.0.1"}, slow.certificate.certificate_pem};
        auto state = tls_mock::StallingTlsServerState{};
        auto origin_thread = std::thread{[&] {
            tls_mock::run_stalling_tls_server(slow.acceptor, *slow.tls.context, state, media_response(sample_png()),
                                              std::chrono::seconds{20});
        }};
        auto const origin_joined = tls_mock::ScopedThreadJoin{origin_thread};

        WHEN("an administrator removes the file before the origin answers")
        {
            auto answer = std::uint16_t{0U};
            auto client = std::thread{[&] {
                answer = fetch(runtime, token, "file");
            }};
            auto const asked = tls_mock::wait_for_flag(state.request_received, std::chrono::seconds{15});
            auto const removed = [&] {
                auto const guard = std::lock_guard{runtime.homeserver.mutex};
                return moderate(runtime, token, "remove", copy);
            }();
            state.released.store(true);
            client.join();

            THEN("the fetched bytes are neither served nor stored")
            {
                REQUIRE(asked);
                REQUIRE(removed == 200U);
                REQUIRE(answer == 404U);
                REQUIRE(runtime.homeserver.database.persistent_store.media_blobs.empty());
            }
        }

        std::filesystem::remove(path);
    }
}
