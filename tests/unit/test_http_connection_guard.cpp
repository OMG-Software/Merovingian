// SPDX-License-Identifier: GPL-3.0-or-later

#include "../support/ScopedThreadJoin.hpp"
#include "../support/TlsMockServer.hpp"
#include "merovingian/core/SocketHandle.hpp"
#include "merovingian/homeserver/Tls.hpp"
#include "merovingian/http/SlowlorisPolicy.hpp"
#include "merovingian/http/ConnectionGuard.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <openssl/ssl.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <array>
#include <memory>
#include <string>
#include <thread>
#include <tuple>

namespace
{

struct SslCtxDeleter final
{
    auto operator()(SSL_CTX* context) const noexcept -> void
    {
        SSL_CTX_free(context);
    }
};

struct SslDeleter final
{
    auto operator()(SSL* connection) const noexcept -> void
    {
        SSL_free(connection);
    }
};

// A TLS client on `fd` that offers exactly `version` and `cipher_list`, at OpenSSL security level 0, so it asks
// for what an old client would. It does not verify the server: the handshake's outcome is all that is asked. True
// when the handshake completed. The socket has a five-second receive timeout, so a server that never answers
// fails the handshake instead of holding the test.
[[nodiscard]] auto client_handshake(int fd, int version, char const* cipher_list) noexcept -> bool
{
    auto const timeout = ::timeval{5, 0};
    if (::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0)
    {
        return false;
    }
    auto const context = std::unique_ptr<SSL_CTX, SslCtxDeleter>{SSL_CTX_new(TLS_client_method())};
    if (context == nullptr)
    {
        return false;
    }
    SSL_CTX_set_security_level(context.get(), 0);
    SSL_CTX_set_verify(context.get(), SSL_VERIFY_NONE, nullptr);
    if (SSL_CTX_set_min_proto_version(context.get(), version) != 1 ||
        SSL_CTX_set_max_proto_version(context.get(), version) != 1 ||
        SSL_CTX_set_cipher_list(context.get(), cipher_list) != 1)
    {
        return false;
    }
    auto const connection = std::unique_ptr<SSL, SslDeleter>{SSL_new(context.get())};
    if (connection == nullptr || SSL_set_fd(connection.get(), fd) != 1)
    {
        return false;
    }
    return SSL_connect(connection.get()) == 1;
}

// The outcome of one handshake between `server` and a client offering `version` and `cipher_list`, over a socket
// pair: whether each side completed it.
struct HandshakeOutcome final
{
    bool server_accepted{false};
    bool client_connected{false};
};

[[nodiscard]] auto handshake_with(merovingian::homeserver::TlsServerContext& server, int version,
                                  char const* cipher_list) -> HandshakeOutcome
{
    auto fds = std::array<int, 2>{-1, -1};
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds.data()) == 0);
    auto const server_end = merovingian::core::SocketHandle{fds[0]};
    auto const client_end = merovingian::core::SocketHandle{fds[1]};

    auto outcome = HandshakeOutcome{};
    auto client = std::thread{[&outcome, &client_end, version, cipher_list]() {
        outcome.client_connected = client_handshake(client_end.native_handle(), version, cipher_list);
    }};
    auto const join = merovingian::tests::tls_mock::ScopedThreadJoin{client};
    auto accepted = merovingian::homeserver::accept_tls_connection(server, server_end.native_handle(), 5000);
    outcome.server_accepted = accepted.connection.has_value();
    // Closing the server's end ends a client that is still waiting for an answer.
    accepted.connection.reset();
    std::ignore = ::shutdown(server_end.native_handle(), SHUT_RDWR);
    client.join();
    return outcome;
}

} // namespace

SCENARIO("HTTP slowloris policy validates conservative bounds", "[http][slowloris]")
{
    GIVEN("the default slowloris policy")
    {
        auto const policy = merovingian::http::SlowlorisPolicy{};

        WHEN("the policy is validated")
        {
            auto const valid = merovingian::http::slowloris_policy_is_valid(policy);

            THEN("the conservative bounds are accepted")
            {
                REQUIRE(valid);
                REQUIRE(policy.min_bytes_per_second == 64U);
                REQUIRE(policy.grace_seconds == 5U);
                REQUIRE(policy.header_deadline_seconds == 30U);
            }
        }
    }
}

SCENARIO("HTTP slowloris guard allows grace period and rejects slow progress", "[http][slowloris]")
{
    GIVEN("the default slowloris policy")
    {
        auto const policy = merovingian::http::SlowlorisPolicy{};

        WHEN("request progress samples are evaluated")
        {
            auto const grace_period_too_slow = merovingian::http::request_progress_is_too_slow({0U, 5U}, policy);
            auto const under_rate_too_slow = merovingian::http::request_progress_is_too_slow({63U, 6U}, policy);
            auto const at_rate_too_slow = merovingian::http::request_progress_is_too_slow({64U, 6U}, policy);
            auto const deadline_exceeded_too_slow =
                merovingian::http::request_progress_is_too_slow({4096U, 31U}, policy);

            THEN("only slow or deadline-exceeded progress is rejected")
            {
                REQUIRE_FALSE(grace_period_too_slow);
                REQUIRE(under_rate_too_slow);
                REQUIRE_FALSE(at_rate_too_slow);
                REQUIRE(deadline_exceeded_too_slow);
            }
        }
    }
}

SCENARIO("HTTP slowloris policy summary is stable", "[http][slowloris]")
{
    GIVEN("the default slowloris policy")
    {
        auto const policy = merovingian::http::SlowlorisPolicy{};

        WHEN("the policy summary is generated")
        {
            auto const summary = merovingian::http::slowloris_policy_summary(policy);

            THEN("the expected fields are present")
            {
                REQUIRE(summary.find("min_bytes_per_second=64") != std::string::npos);
                REQUIRE(summary.find("grace_seconds=5") != std::string::npos);
                REQUIRE(summary.find("header_deadline_seconds=30") != std::string::npos);
            }
        }
    }
}

SCENARIO("TLS server context excludes non-forward-secret cipher suites", "[http][tls][security]")
{
    // Security audit 2026-09 L-04: HIGH:!aNULL:!MD5:!RC4:!3DES still permitted
    // plain-RSA key exchange (no forward secrecy) and CBC/HMAC suites. This
    // only governs SSL_CTX_set_cipher_list, which configures TLS 1.2-and-below
    // suites; TLS 1.3 ciphersuites are selected separately (OpenSSL's
    // compiled-in defaults, never touched by Tls.cpp) and must stay available.
    GIVEN("a TLS server context built with the hardened cipher list")
    {
        auto certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto result = merovingian::homeserver::make_tls_server_context(certificate.certificate_file,
                                                                       certificate.private_key_file);
        REQUIRE(result.ok());

        WHEN("the effective enabled cipher suites are inspected")
        {
            auto* const ciphers = SSL_CTX_get_ciphers(&result.context->native_handle());
            REQUIRE(ciphers != nullptr);
            REQUIRE(sk_SSL_CIPHER_num(ciphers) > 0);

            auto saw_tls13_suite = false;
            auto saw_rsa_key_exchange = false;
            for (auto i = 0; i < sk_SSL_CIPHER_num(ciphers); ++i)
            {
                auto const* cipher = sk_SSL_CIPHER_value(ciphers, i);
                if (SSL_CIPHER_get_kx_nid(cipher) == NID_kx_rsa)
                {
                    saw_rsa_key_exchange = true;
                }
                if (std::string{SSL_CIPHER_get_name(cipher)}.starts_with("TLS_"))
                {
                    saw_tls13_suite = true;
                }
            }

            THEN("no enabled suite uses plain RSA key exchange, and a TLS 1.3 ciphersuite is still present")
            {
                REQUIRE_FALSE(saw_rsa_key_exchange);
                REQUIRE(saw_tls13_suite);
            }
        }
    }
}

SCENARIO("A TLS listener refuses a TLS 1.0, 1.1 or 1.2 handshake and completes a TLS 1.3 one",
         "[http][tls][security][casa]")
{
    // The inbound minimum is TLS 1.3 (ADR-0880), above CASA 4.1.1's TLS 1.2 (ASVS 9.1.2; NIST SP 800-52r2). The
    // server context is lowered to OpenSSL security level 0 first, which on its own would allow TLS 1.0 and 1.1, so
    // that only the version floor make_tls_server_context sets stands between an old client and a session.
    GIVEN("a TLS server context built by make_tls_server_context, at security level 0")
    {
        auto certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto result = merovingian::homeserver::make_tls_server_context(certificate.certificate_file,
                                                                       certificate.private_key_file);
        // Reached through a guarded expression: clang-tidy does not take a REQUIRE as a check.
        auto* const context = result.context.has_value() ? &*result.context : nullptr;
        REQUIRE(context != nullptr);
        auto& server = *context;
        SSL_CTX_set_security_level(&server.native_handle(), 0);

        WHEN("its protocol floor is read")
        {
            auto const minimum = SSL_CTX_get_min_proto_version(&server.native_handle());

            THEN("it is TLS 1.3")
            {
                REQUIRE(minimum == TLS1_3_VERSION);
            }
        }

        WHEN("a client that offers only TLS 1.0 or TLS 1.1, with every suite of that version, connects")
        {
            auto const version = GENERATE(TLS1_VERSION, TLS1_1_VERSION);
            auto const outcome = handshake_with(server, version, "ALL:@SECLEVEL=0");

            THEN("neither side completes the handshake")
            {
                REQUIRE_FALSE(outcome.server_accepted);
                REQUIRE_FALSE(outcome.client_connected);
            }
        }

        WHEN("a client that offers only TLS 1.2, with a forward-secret AEAD suite the listener's TLS 1.2 list names, "
             "connects")
        {
            auto const suite =
                GENERATE(as<char const*>{}, "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-CHACHA20-POLY1305");
            auto const outcome = handshake_with(server, TLS1_2_VERSION, suite);

            THEN("neither side completes the handshake")
            {
                REQUIRE_FALSE(outcome.server_accepted);
                REQUIRE_FALSE(outcome.client_connected);
            }
        }

        WHEN("a client that offers only TLS 1.3, with the library's TLS 1.3 suites, connects")
        {
            auto const outcome = handshake_with(server, TLS1_3_VERSION, "DEFAULT");

            THEN("both sides complete the handshake")
            {
                REQUIRE(outcome.server_accepted);
                REQUIRE(outcome.client_connected);
            }
        }
    }
}
