// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/appservice/Registration.hpp"
#include "merovingian/bootstrap/ExitCode.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/ConfigParseResult.hpp"
#include "merovingian/config/ConfigParser.hpp"
#include "merovingian/config/FederationWorkerConfig.hpp"
#include "merovingian/config/ListenerConfig.hpp"
#include "merovingian/config/ReloadPlan.hpp"
#include "merovingian/config/ReloadPolicy.hpp"
#include "merovingian/core/Error.hpp"
#include "merovingian/core/ErrorCode.hpp"
#include "merovingian/core/FileDescriptor.hpp"
#include "merovingian/core/LibraryVersion.hpp"
#include "merovingian/core/SecretBuffer.hpp"
#include "merovingian/database/RuntimeDatabaseConfig.hpp"
#include "merovingian/email/SmtpClient.hpp"
#include "merovingian/email/SmtpEndpoint.hpp"
#include "merovingian/federation/RuntimeFederationConfig.hpp"
#include "merovingian/homeserver/AdminSecondFactor.hpp"
#include "merovingian/homeserver/AppserviceDelivery.hpp"
#include "merovingian/homeserver/AuthService.hpp"
#include "merovingian/homeserver/ClientServerClock.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/ClientTxnPrune.hpp"
#include "merovingian/homeserver/DeferredPduRetryJob.hpp"
#include "merovingian/homeserver/DelayedEvents.hpp"
#include "merovingian/homeserver/EmailPushJob.hpp"
#include "merovingian/homeserver/FederationProxy.hpp"
#include "merovingian/homeserver/HttpConnectionDispatcher.hpp"
#include "merovingian/homeserver/HttpServeStats.hpp"
#include "merovingian/homeserver/HttpServeTuning.hpp"
#include "merovingian/homeserver/HttpServer.hpp"
#include "merovingian/homeserver/LibraryVersions.hpp"
#include "merovingian/homeserver/LiveKitDelegations.hpp"
#include "merovingian/homeserver/LocalDatabaseScope.hpp"
#include "merovingian/homeserver/LocalHttpRouter.hpp"
#include "merovingian/homeserver/PeriodicJob.hpp"
#include "merovingian/homeserver/PushRetryJob.hpp"
#include "merovingian/homeserver/RetentionSweep.hpp"
#include "merovingian/homeserver/RoomService.hpp"
#include "merovingian/homeserver/StickyEventPrune.hpp"
#include "merovingian/homeserver/StreamTokenEpoch.hpp"
#include "merovingian/homeserver/TestOnlyProcessHardening.hpp"
#include "merovingian/homeserver/Tls.hpp"
#include "merovingian/homeserver/TlsServerContext.hpp"
#include "merovingian/media/ClamdScanner.hpp"
#include "merovingian/media/RuntimeMediaConfig.hpp"
#include "merovingian/media/Thumbnailer.hpp"
#include "merovingian/media/ThumbnailerConfig.hpp"
#include "merovingian/net/ListenerRole.hpp"
#include "merovingian/net/RuntimeListeners.hpp"
#include "merovingian/net/ShutdownSignal.hpp"
#include "merovingian/net/TcpAcceptor.hpp"
#include "merovingian/observability/LogLevel.hpp"
#include "merovingian/observability/SingleLog.hpp"
#include "merovingian/platform/AllocatorThresholds.hpp"
#include "merovingian/platform/FileKind.hpp"
#include "merovingian/platform/FileMetadataSupport.hpp"
#include "merovingian/platform/HardeningSelfCheck.hpp"
#include "merovingian/platform/HardeningStatus.hpp"
#include "merovingian/platform/RuntimeHardening.hpp"
#include "merovingian/platform/SeccompHardening.hpp"
#include "merovingian/platform/SignalHardening.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace
{

constexpr auto version = std::string_view{"1.1.3"};

struct BootstrapConfigResult final
{
    merovingian::config::ConfigParseResult parsed{};
    merovingian::bootstrap::ExitCode failure_code{merovingian::bootstrap::ExitCode::success};
    std::string source{"defaults"};
    // Absolute path to the config file; empty when using compiled-in defaults.
    std::string config_path{};
};

[[nodiscard]] auto reject_config(merovingian::bootstrap::ExitCode code, std::string field, std::string message)
    -> BootstrapConfigResult
{
    auto result = BootstrapConfigResult{};
    result.failure_code = code;
    result.parsed.findings.push_back({std::move(field), std::move(message)});
    return result;
}

[[nodiscard]] auto classify_config_findings(merovingian::config::ConfigParseResult parsed, std::string source)
    -> BootstrapConfigResult
{
    if (parsed.findings.empty())
    {
        return {std::move(parsed), merovingian::bootstrap::ExitCode::success, std::move(source)};
    }

    auto has_parse_finding = false;
    for (auto const& finding : parsed.findings)
    {
        has_parse_finding = has_parse_finding || finding.field == "config" || finding.field == "arguments" ||
                            finding.field.starts_with("line ") || finding.message == "unknown configuration key" ||
                            finding.message == "duplicate configuration key" ||
                            finding.message == "expected boolean value" ||
                            finding.message == "expected unsigned integer value" ||
                            finding.message == "expected database role runtime or migration";
    }

    return {
        std::move(parsed),
        has_parse_finding ? merovingian::bootstrap::ExitCode::config_parse_error
                          : merovingian::bootstrap::ExitCode::config_validation_error,
        std::move(source),
    };
}

[[nodiscard]] auto validate_config_file_metadata(std::string const& path) -> BootstrapConfigResult
{
    auto const metadata_result = merovingian::platform::read_posix_file_metadata(path);
    if (!metadata_result.metadata.has_value())
    {
        return reject_config(merovingian::bootstrap::ExitCode::config_io_error, "config.path",
                             "unable to inspect configuration file metadata: " + metadata_result.error);
    }

    if (metadata_result.metadata->kind == merovingian::platform::FileKind::missing)
    {
        return reject_config(merovingian::bootstrap::ExitCode::config_io_error, "config.path",
                             "configuration file does not exist");
    }

    if (!merovingian::platform::is_secure_config_file(*metadata_result.metadata))
    {
        return reject_config(
            merovingian::bootstrap::ExitCode::config_validation_error, "config.path",
            "configuration file must be a regular file without group/other write or execute permissions");
    }

    return {};
}

[[nodiscard]] auto validate_existing_secret_file_metadata(std::string const& path, std::string const& field,
                                                          bool allow_missing) -> BootstrapConfigResult
{
    auto const metadata_result = merovingian::platform::read_posix_file_metadata(path);
    if (!metadata_result.metadata.has_value())
    {
        return reject_config(merovingian::bootstrap::ExitCode::config_io_error, field,
                             "unable to inspect secret file metadata: " + metadata_result.error);
    }

    if (metadata_result.metadata->kind == merovingian::platform::FileKind::missing)
    {
        if (allow_missing)
        {
            return {};
        }
        return reject_config(merovingian::bootstrap::ExitCode::config_io_error, field, "secret file does not exist");
    }

    if (!merovingian::platform::is_secure_secret_file(*metadata_result.metadata))
    {
        return reject_config(merovingian::bootstrap::ExitCode::config_validation_error, field,
                             "secret file must be a regular owner-only non-executable file");
    }

    return {};
}

[[nodiscard]] auto validate_existing_certificate_file_metadata(std::string const& path, std::string const& field)
    -> BootstrapConfigResult
{
    auto const metadata_result = merovingian::platform::read_posix_file_metadata(path);
    if (!metadata_result.metadata.has_value())
    {
        return reject_config(merovingian::bootstrap::ExitCode::config_io_error, field,
                             "unable to inspect TLS certificate file metadata: " + metadata_result.error);
    }

    if (metadata_result.metadata->kind == merovingian::platform::FileKind::missing)
    {
        return reject_config(merovingian::bootstrap::ExitCode::config_io_error, field,
                             "TLS certificate file does not exist");
    }

    if (!merovingian::platform::is_secure_config_file(*metadata_result.metadata))
    {
        return reject_config(merovingian::bootstrap::ExitCode::config_validation_error, field,
                             "TLS certificate file must be a regular non-executable file without group/other write");
    }

    return {};
}

[[nodiscard]] auto validate_existing_listener_tls_files(merovingian::config::ListenerConfig const& listener,
                                                        std::string const& prefix) -> BootstrapConfigResult
{
    if (!listener.tls)
    {
        return {};
    }

    auto certificate_validation =
        validate_existing_certificate_file_metadata(listener.tls_certificate_file, prefix + ".tls_certificate_file");
    if (!certificate_validation.parsed.findings.empty())
    {
        return certificate_validation;
    }

    return validate_existing_secret_file_metadata(listener.tls_private_key_file, prefix + ".tls_private_key_file",
                                                  false);
}

[[nodiscard]] auto validate_existing_secret_files(merovingian::config::Config const& config) -> BootstrapConfigResult
{
    // The master key is the root secret every derived key (signing-secret box,
    // access-token HMAC, federation-worker IPC auth) comes from. When the
    // operator has configured one, it must pass the same owner-only,
    // non-executable, regular-file, TOCTOU-safe metadata check as every other
    // secret file.
    if (!config.security().secrets.master_key_file.empty())
    {
        auto master_key_validation = validate_existing_secret_file_metadata(config.security().secrets.master_key_file,
                                                                            "security.secrets.master_key_file", false);
        if (!master_key_validation.parsed.findings.empty())
        {
            return master_key_validation;
        }
    }

    // server.email.password_file holds the SMTP AUTH password: owner-only like every other secret.
    if (!config.server().email.password_file.empty())
    {
        auto email_password_validation = validate_existing_secret_file_metadata(config.server().email.password_file,
                                                                                "server.email.password_file", false);
        if (!email_password_validation.parsed.findings.empty())
        {
            return email_password_validation;
        }
    }

    // server.turn.shared_secret_file holds the TURN shared secret: owner-only like every other secret.
    if (!config.server().turn.shared_secret_file.empty())
    {
        auto turn_secret_validation = validate_existing_secret_file_metadata(config.server().turn.shared_secret_file,
                                                                             "server.turn.shared_secret_file", false);
        if (!turn_secret_validation.parsed.findings.empty())
        {
            return turn_secret_validation;
        }
    }

    // server.rtc.livekit.api_secret_file holds the LiveKit API secret (ADR-0829): owner-only like every other secret.
    if (!config.server().rtc.token_service.api_secret_file.empty())
    {
        auto livekit_secret_validation = validate_existing_secret_file_metadata(
            config.server().rtc.token_service.api_secret_file, "server.rtc.livekit.api_secret_file", false);
        if (!livekit_secret_validation.parsed.findings.empty())
        {
            return livekit_secret_validation;
        }
    }

    auto database_validation =
        validate_existing_secret_file_metadata(config.database().uri_file, "database.uri_file", true);
    if (!database_validation.parsed.findings.empty())
    {
        return database_validation;
    }

    auto client_tls_validation = validate_existing_listener_tls_files(config.listeners().client, "listeners.client");
    if (!client_tls_validation.parsed.findings.empty())
    {
        return client_tls_validation;
    }

    auto federation_tls_validation =
        validate_existing_listener_tls_files(config.listeners().federation, "listeners.federation");
    if (!federation_tls_validation.parsed.findings.empty())
    {
        return federation_tls_validation;
    }

    // G3 (ADR-0887): the admin listener's TLS files, and its scrape token, which is a secret like the master key.
    if (auto const& admin = config.listeners().admin; admin.enabled)
    {
        auto admin_tls_validation = validate_existing_listener_tls_files(
            merovingian::config::ListenerConfig{admin.bind, admin.tls, false, admin.tls_certificate_file,
                                                admin.tls_private_key_file},
            "listeners.admin");
        if (!admin_tls_validation.parsed.findings.empty())
        {
            return admin_tls_validation;
        }
        if (!admin.metrics_token_file.empty())
        {
            auto token_validation =
                validate_existing_secret_file_metadata(admin.metrics_token_file, "listeners.admin.metrics_token_file",
                                                       false);
            if (!token_validation.parsed.findings.empty())
            {
                return token_validation;
            }
        }
    }

    // Each appservice.registration_files entry holds that appservice's as_token and hs_token: owner-only like every
    // other secret (CASA 6.7.1, ADR-0888). A missing file keeps its earlier answer, so start leaves that appservice
    // out with a warning; an insecure, empty or oversized one stops here with exit 79.
    for (auto const& registration_file : config.appservice().registration_files)
    {
        auto const check = merovingian::appservice::check_registration_file(registration_file);
        if (check.code() != merovingian::core::ErrorCode::none)
        {
            return reject_config(check.code() == merovingian::core::ErrorCode::io_failure
                                     ? merovingian::bootstrap::ExitCode::config_io_error
                                     : merovingian::bootstrap::ExitCode::config_validation_error,
                                 "appservice.registration_files", check.message());
        }
    }

    return {};
}

[[nodiscard]] auto load_config_from_file(std::string const& path) -> BootstrapConfigResult
{
    auto metadata_validation = validate_config_file_metadata(path);
    if (!metadata_validation.parsed.findings.empty())
    {
        return metadata_validation;
    }

    auto input = std::ifstream{path, std::ios::binary};
    if (!input.is_open())
    {
        return reject_config(merovingian::bootstrap::ExitCode::config_io_error, "config.path",
                             "unable to open configuration file");
    }

    auto contents = std::string{};
    contents.reserve(4096U);

    auto chunk = std::string(4096U, '\0');
    while (input)
    {
        input.read(chunk.data(), static_cast<std::streamsize>(chunk.size()));
        auto const bytes_read = input.gcount();
        if (bytes_read > 0)
        {
            if (contents.size() + static_cast<std::size_t>(bytes_read) > merovingian::config::max_config_bytes)
            {
                return reject_config(merovingian::bootstrap::ExitCode::config_parse_error, "config",
                                     "configuration file is too large");
            }

            contents.append(chunk.data(), static_cast<std::size_t>(bytes_read));
        }
    }

    if (input.bad())
    {
        return reject_config(merovingian::bootstrap::ExitCode::config_io_error, "config.path",
                             "error while reading configuration file");
    }

    auto result = classify_config_findings(merovingian::config::parse_key_value_config(contents), "file");
    if (!result.parsed.findings.empty())
    {
        return result;
    }

    auto secret_validation = validate_existing_secret_files(result.parsed.config);
    if (!secret_validation.parsed.findings.empty())
    {
        return secret_validation;
    }

    // ADR-0220: with a relay this build's libcurl cannot speak, email pushers would be accepted
    // and never delivered. Refuse to start instead.
    if (auto const relay = merovingian::email::parse_smtp_url(result.parsed.config.server().email.smtp_url);
        relay.has_value() && !merovingian::email::smtp_protocol_available(relay->implicit_tls))
    {
        return reject_config(merovingian::bootstrap::ExitCode::config_validation_error, "server.email.smtp_url",
                             "the libcurl this server is built with cannot speak this relay's protocol");
    }

    // ADR-0566: the main process cannot connect to a clamd socket under FreeBSD Capsicum or OpenBSD unveil.
    // Refuse to start rather than quarantine every file at run time.
    if (!result.parsed.config.security().media.clamd_socket_path.empty() &&
        !merovingian::media::clamd_supported_on_this_platform())
    {
        return reject_config(merovingian::bootstrap::ExitCode::config_validation_error,
                             "security.media.clamd_socket_path",
                             "the clamd scanner is not supported on this platform: the sandbox forbids connecting to "
                             "its socket from the main process");
    }

    result.config_path = path;
    return result;
}

struct ParsedArgs final
{
    bool dry_run{false};
    bool after_restore{false};
    bool debug_logging{false};
    std::optional<std::string> log_file{};
    std::optional<std::string> bootstrap_admin_localpart{};
    std::optional<std::string> bootstrap_admin_password_file{};
    // G3 (ADR-0887): enrol an administrator's TOTP secret, write its otpauth URI to a new owner-only file, and exit.
    std::optional<std::string> enrol_admin_totp_localpart{};
    std::optional<std::string> admin_totp_uri_file{};
    std::optional<std::string> error{};
    std::vector<std::string_view> positional{};
};

[[nodiscard]] auto parse_args(int argc, char const* const* argv) -> ParsedArgs
{
    auto parsed = ParsedArgs{};
    parsed.positional.reserve(static_cast<std::size_t>(argc));
    for (auto index = 1; index < argc; ++index)
    {
        auto const argument = std::string_view{argv[index]};
        if (argument == "--dry-run")
        {
            parsed.dry_run = true;
            continue;
        }
        if (argument == "--after-restore")
        {
            parsed.after_restore = true;
            continue;
        }
        if (argument == "--debug")
        {
            parsed.debug_logging = true;
            continue;
        }
        if (argument == "--log-file")
        {
            if (parsed.log_file.has_value())
            {
                parsed.error = "--log-file specified more than once";
                return parsed;
            }
            if (index + 1 >= argc)
            {
                parsed.error = "--log-file requires a path";
                return parsed;
            }
            parsed.log_file = argv[++index];
            continue;
        }
        if (argument == "--bootstrap-admin")
        {
            if (parsed.bootstrap_admin_localpart.has_value())
            {
                parsed.error = "--bootstrap-admin specified more than once";
                return parsed;
            }
            if (index + 1 >= argc)
            {
                parsed.error = "--bootstrap-admin requires a localpart";
                return parsed;
            }
            parsed.bootstrap_admin_localpart = argv[++index];
            continue;
        }
        if (argument == "--bootstrap-admin-password-file")
        {
            if (parsed.bootstrap_admin_password_file.has_value())
            {
                parsed.error = "--bootstrap-admin-password-file specified more than once";
                return parsed;
            }
            if (index + 1 >= argc)
            {
                parsed.error = "--bootstrap-admin-password-file requires a path";
                return parsed;
            }
            parsed.bootstrap_admin_password_file = argv[++index];
            continue;
        }
        if (argument == "--enrol-admin-totp" || argument == "--admin-totp-uri-file")
        {
            auto& slot = argument == "--enrol-admin-totp" ? parsed.enrol_admin_totp_localpart
                                                          : parsed.admin_totp_uri_file;
            if (slot.has_value())
            {
                parsed.error = std::string{argument} + " specified more than once";
                return parsed;
            }
            if (index + 1 >= argc)
            {
                parsed.error = std::string{argument} +
                               (argument == "--enrol-admin-totp" ? " requires a localpart" : " requires a path");
                return parsed;
            }
            slot = argv[++index];
            continue;
        }
        parsed.positional.push_back(argument);
    }
    if (parsed.bootstrap_admin_localpart.has_value() != parsed.bootstrap_admin_password_file.has_value())
    {
        parsed.error = "--bootstrap-admin and --bootstrap-admin-password-file must be used together";
    }
    // ADR-0592: --after-restore only starts a fresh stream token epoch and exits, so nothing else it could be
    // combined with would run.
    if (parsed.after_restore && (parsed.dry_run || parsed.bootstrap_admin_localpart.has_value()))
    {
        parsed.error = "--after-restore cannot be combined with --dry-run or --bootstrap-admin";
    }
    if (parsed.enrol_admin_totp_localpart.has_value() != parsed.admin_totp_uri_file.has_value())
    {
        parsed.error = "--enrol-admin-totp and --admin-totp-uri-file must be used together";
    }
    // G3 (ADR-0887): enrolment runs alone and exits, so nothing it could be combined with would run.
    if (parsed.enrol_admin_totp_localpart.has_value() &&
        (parsed.dry_run || parsed.after_restore || parsed.bootstrap_admin_localpart.has_value()))
    {
        parsed.error = "--enrol-admin-totp cannot be combined with --dry-run, --after-restore or --bootstrap-admin";
    }
    return parsed;
}

[[nodiscard]] auto usage_error(std::string message) -> BootstrapConfigResult
{
    return reject_config(merovingian::bootstrap::ExitCode::usage_error, "arguments", std::move(message));
}

[[nodiscard]] auto build_config_from_positional(std::vector<std::string_view> const& positional)
    -> BootstrapConfigResult
{
    if (positional.empty())
    {
        // Try the system config file installed by the package manager before
        // falling back to compiled-in defaults (which fail validation and are
        // only useful for --dry-run inspection during development).
        auto constexpr system_config = std::string_view{MEROVINGIAN_SYSCONFDIR "/merovingian/merovingian.conf"};
        if (std::filesystem::exists(system_config))
        {
            return load_config_from_file(std::string{system_config});
        }
        auto const config = merovingian::config::Config{};
        return classify_config_findings({config, merovingian::config::validate(config)}, "defaults");
    }

    if (positional.size() == 2U && positional[0] == "--config")
    {
        return load_config_from_file(std::string{positional[1]});
    }

    return usage_error("usage: merovingian-server [--dry-run] [--debug] [--log-file <path>] [--config <path>] "
                       "[--after-restore] [--bootstrap-admin <localpart> --bootstrap-admin-password-file <path>] "
                       "[--enrol-admin-totp <localpart> --admin-totp-uri-file <path>] "
                       "[--check-config <path>] [--plan-config-reload <current> <next>] [--help] [--version]");
}

[[nodiscard]] auto is_help_request(int argc, char const* const* argv) noexcept -> bool
{
    return argc == 2 && (std::string_view{argv[1]} == "--help" || std::string_view{argv[1]} == "-h");
}

[[nodiscard]] auto is_version_request(int argc, char const* const* argv) noexcept -> bool
{
    return argc == 2 && std::string_view{argv[1]} == "--version";
}

[[nodiscard]] auto is_check_config_request(int argc, char const* const* argv) noexcept -> bool
{
    return argc == 3 && std::string_view{argv[1]} == "--check-config";
}

[[nodiscard]] auto is_plan_config_reload_request(int argc, char const* const* argv) noexcept -> bool
{
    return argc == 4 && std::string_view{argv[1]} == "--plan-config-reload";
}

auto print_help() -> void
{
    std::cout << "The Merovingian Matrix homeserver\n"
              << "\n"
              << "Usage:\n"
              << "  merovingian-server [--dry-run]\n"
              << "  merovingian-server [--dry-run] --config <path>\n"
              << "  merovingian-server [--config <path>] --bootstrap-admin <localpart> "
                 "--bootstrap-admin-password-file <path>\n"
              << "  merovingian-server [--config <path>] --after-restore\n"
              << "  merovingian-server [--config <path>] --enrol-admin-totp <localpart> --admin-totp-uri-file <path>\n"
              << "  merovingian-server --check-config <path>\n"
              << "  merovingian-server --plan-config-reload <current> <next>\n"
              << "  merovingian-server --help\n"
              << "  merovingian-server --version\n"
              << "\n"
              << "Configuration is validated before startup continues.\n"
              << "--dry-run validates and prints the startup summary without binding listeners.\n"
              << "--debug enables debug-level console diagnostics for request and room-flow triage.\n"
              << "--log-file <path> writes trace/debug diagnostics to the selected file.\n"
              << "--after-restore starts a fresh sync token epoch and exits. Run it once after restoring a database\n"
              << "  backup, with the server stopped, before starting the server again.\n"
              << "--enrol-admin-totp gives an administrator a new TOTP secret (replacing any earlier one), writes its\n"
              << "  otpauth URI to a new mode-0400 file that must not exist yet, and exits. Load the URI into an\n"
              << "  authenticator, then delete the file. The operator routes need a code from it.\n";
}

auto configure_logging(ParsedArgs const& args) -> void
{
    if (args.debug_logging)
    {
        merovingian::observability::SingleLog::instance().set_console_log_level(
            merovingian::observability::LogLevel::debug);
    }
    if (args.log_file.has_value() &&
        !merovingian::observability::SingleLog::instance().set_log_file_path(*args.log_file))
    {
        // Logging continues on the console only; without this the operator
        // would find neither a log file nor any reason for its absence.
        LOG_ERROR("Log file refused, logging to the console only: --log-file must name a regular file owned by "
                  "the service user, not a symlink or device (ISO-6, ADR-0146)");
    }
}

// G3 (ADR-0887): creates a new file at `path`, mode 0400, refusing a path that exists or is a symbolic link. The
// enrolment creates it before it changes anything, so a path that cannot be used leaves the old secret in place.
[[nodiscard]] auto create_new_owner_only_file(std::string const& path) -> merovingian::core::FileDescriptor
{
    return merovingian::core::FileDescriptor{
        ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, S_IRUSR)};
}

// Writes `text` to the file `create_new_owner_only_file` made at `path` and closes it. On a short write or a failed
// close the file is removed, so no partial secret is left behind.
[[nodiscard]] auto write_and_close_new_file(merovingian::core::FileDescriptor file, std::string const& path,
                                            std::string_view text) -> bool
{
    auto written = std::size_t{0U};
    while (written < text.size())
    {
        auto const result = ::write(file.get(), text.data() + written, text.size() - written);
        if (result < 0 && errno == EINTR)
        {
            continue;
        }
        if (result <= 0)
        {
            break;
        }
        written += static_cast<std::size_t>(result);
    }
    // Synced before it is closed: the caller commits the secret only once the URI is on disk.
    auto const synced = written == text.size() && ::fsync(file.get()) == 0;
    auto const closed = ::close(file.release()) == 0;
    if (!synced || !closed)
    {
        std::ignore = ::unlink(path.c_str());
        return false;
    }
    return true;
}

[[nodiscard]] auto read_bootstrap_admin_password(std::string const& path)
    -> std::optional<merovingian::core::SecretBuffer>
{
    return merovingian::platform::read_secure_secret_line("--bootstrap-admin-password-file", path, 4096U);
}

auto print_version() -> void
{
    std::cout << "merovingian-server " << version << '\n';
}

auto log_config_findings(BootstrapConfigResult const& result) -> void
{
    for (auto const& finding : result.parsed.findings)
    {
        LOG_CRITICAL("Configuration rejected: " + finding.field + ": " + finding.message);
    }
}

auto check_config_file(std::string const& path) -> int
{
    auto const result = load_config_from_file(path);
    if (!result.parsed.findings.empty())
    {
        log_config_findings(result);
        return merovingian::bootstrap::to_int(result.failure_code);
    }

    std::cout << "Configuration check passed: " << path << '\n';
    return merovingian::bootstrap::to_int(merovingian::bootstrap::ExitCode::success);
}

auto plan_config_reload(std::string const& current_path, std::string const& next_path) -> int
{
    auto const current = load_config_from_file(current_path);
    if (!current.parsed.findings.empty())
    {
        log_config_findings(current);
        return merovingian::bootstrap::to_int(current.failure_code);
    }

    auto const next = load_config_from_file(next_path);
    if (!next.parsed.findings.empty())
    {
        log_config_findings(next);
        return merovingian::bootstrap::to_int(next.failure_code);
    }

    auto const plan = merovingian::config::build_reload_plan(current.parsed.config, next.parsed.config);
    std::cout << merovingian::config::reload_plan_summary(plan) << '\n';
    if (!plan.has_changes())
    {
        std::cout << "Reload action: no changes" << '\n';
    }
    else if (plan.has_restart_required_changes())
    {
        std::cout << "Reload action: restart required" << '\n';
    }
    else
    {
        std::cout << "Reload action: reloadable" << '\n';
    }

    for (auto const& change : plan.changes())
    {
        std::cout << change.key << '=' << merovingian::config::reload_policy_name(change.policy) << '\n';
    }

    return merovingian::bootstrap::to_int(merovingian::bootstrap::ExitCode::success);
}

auto log_hardening_summary(merovingian::platform::HardeningSelfCheck const& self_check) -> void
{
    LOG_INFO("Startup hardening checks: " + std::to_string(self_check.count()));
    for (auto const& check : self_check.checks())
    {
        auto const status_name = std::string{merovingian::platform::hardening_status_name(check.status)};
        auto const suffix = check.note.empty() ? std::string{} : (" note=" + check.note);
        if (check.status == merovingian::platform::HardeningStatus::disabled ||
            check.status == merovingian::platform::HardeningStatus::unknown)
        {
            LOG_WARNING("Hardening self-check: " + check.name + "=" + status_name + suffix);
        }
        else
        {
            LOG_INFO("Hardening self-check: " + check.name + "=" + status_name + suffix);
        }
    }
    LOG_INFO("Hardening readiness: ready=" + std::string{self_check.is_ready() ? "true" : "false"} +
             " blockers=" + std::to_string(self_check.production_blocker_count()));
}

// Every library the server runs (0.12.46): its version, whether it is compiled in (static) or a
// shared object an OS update can replace (dynamic), and what it was built against. libpng and
// libjpeg-turbo are linked only into the thumbnail worker, so the worker is asked, through the
// same sandboxed spawn as a thumbnail. Runs before the server's own hardening.
auto log_library_versions(merovingian::media::RuntimeMediaConfig const& media) -> void
{
    for (auto const& library : merovingian::homeserver::linked_library_versions())
    {
        LOG_INFO("Library " + merovingian::core::library_version_log_line(library));
    }
    if (!media.thumbnailing_enabled || media.thumbnail_worker_path.empty())
    {
        LOG_INFO("Thumbnail worker libraries not reported: thumbnailing is disabled");
        return;
    }
    auto worker = merovingian::media::ThumbnailerConfig{};
    worker.worker_path = media.thumbnail_worker_path;
    worker.timeout_seconds = media.thumbnail_timeout_seconds;
    auto const report = merovingian::media::query_thumbnail_worker_libraries(worker);
    if (!report.libraries.has_value())
    {
        LOG_WARNING("Thumbnail worker libraries not reported: " + report.error.message());
        return;
    }
    for (auto const& library : *report.libraries)
    {
        LOG_INFO("Thumbnail worker library " + merovingian::core::library_version_log_line(library));
    }
}

auto log_startup_summary(BootstrapConfigResult const& result) -> void
{
    auto const& config = result.parsed.config;
    auto const runtime_database = merovingian::database::make_runtime_database_config(config);
    auto const runtime_federation = merovingian::federation::make_runtime_federation_config(config);
    auto const runtime_listeners = merovingian::net::make_runtime_listeners(config);
    auto const runtime_media = merovingian::media::make_runtime_media_config(config);

    LOG_INFO("Configuration validation passed");
    LOG_INFO("Configuration source: " + result.source);
    LOG_INFO("Server name: " + config.server().server_name);
    LOG_INFO("Public base URL: " + config.server().public_baseurl);
    LOG_INFO(merovingian::database::database_summary(runtime_database));
    LOG_INFO(merovingian::federation::federation_summary(runtime_federation));
    LOG_INFO(merovingian::media::media_summary(runtime_media));
    LOG_INFO("Client listener: " + config.listeners().client.bind);
    LOG_INFO("Federation listener: " + config.listeners().federation.bind);
    LOG_INFO("Admin listener: " +
             (config.listeners().admin.enabled ? config.listeners().admin.bind : std::string{"disabled"}));
    LOG_INFO("Planned runtime listeners: " + std::to_string(runtime_listeners.count()));
    for (auto const& listener : runtime_listeners.plans())
    {
        LOG_INFO("Runtime listener planned: " + std::string{merovingian::net::listener_role_name(listener.role)} + " " +
                 listener.bind + " tls=" + std::string{listener.tls ? "true" : "false"});
    }
    LOG_INFO("Registration enabled: " + std::string{config.security().registration.enabled ? "true" : "false"});
    LOG_INFO("Federation enabled: " + std::string{config.security().federation.enabled ? "true" : "false"});
    LOG_INFO("Media upload limit: " + config.security().media.max_upload_size);
    // ADR-0246: the memory budget behind a 429 "too many concurrent authentication attempts".
    LOG_INFO("Concurrent password hashes: " + std::to_string(config.security().password_hashing.max_concurrent));
    if (runtime_media.clamd.enabled())
    {
        LOG_INFO("Malware scanning: clamd at " + runtime_media.clamd.socket_path + ", timeout " +
                 std::to_string(runtime_media.clamd.timeout_ms) + " ms, scans up to " +
                 std::to_string(runtime_media.clamd.max_scan_bytes) + " bytes");
        if (runtime_media.clamd.max_scan_bytes < runtime_media.max_upload_bytes)
        {
            LOG_WARNING("security.media.clamd_max_scan_size is below security.media.max_upload_size: media between "
                        "the two is never scanned and stays quarantined");
        }
    }
    log_library_versions(runtime_media);
}

struct BindEndpoint final
{
    bool ok{false};
    std::string host{};
    std::uint16_t port{0U};
    std::string error{};
};

[[nodiscard]] auto parse_bind(std::string_view bind) -> BindEndpoint
{
    auto const separator = bind.rfind(':');
    if (separator == std::string_view::npos || separator == 0U || separator + 1U >= bind.size())
    {
        return {false, {}, 0U, "listener bind must be host:port"};
    }
    auto host = bind.substr(0U, separator);
    if (!host.empty() && host.front() == '[' && host.back() == ']')
    {
        host.remove_prefix(1U);
        host.remove_suffix(1U);
    }
    auto port = std::uint32_t{0U};
    for (auto const character : bind.substr(separator + 1U))
    {
        if (character < '0' || character > '9')
        {
            return {false, {}, 0U, "listener port must be numeric"};
        }
        auto const digit = static_cast<std::uint32_t>(character - '0');
        port = (port * 10U) + digit;
        if (port > 65535U)
        {
            return {false, {}, 0U, "listener port is out of range"};
        }
    }
    if (port == 0U)
    {
        return {false, {}, 0U, "listener port must be non-zero"};
    }
    return {true, std::string{host}, static_cast<std::uint16_t>(port), {}};
}

struct ListenerBinding final
{
    merovingian::net::ListenerRole role{merovingian::net::ListenerRole::client};
    merovingian::net::TcpAcceptor acceptor{};
    std::optional<merovingian::homeserver::TlsServerContext> tls_context{};
};

[[nodiscard]] auto open_listeners(merovingian::net::RuntimeListeners const& plans,
                                  std::vector<ListenerBinding>& bindings, std::string& error) -> bool
{
    for (auto const& plan : plans.plans())
    {
        auto tls_context = std::optional<merovingian::homeserver::TlsServerContext>{};
        if (plan.tls)
        {
            auto context_result = merovingian::homeserver::make_tls_server_context(
                plan.tls_certificate_file, plan.tls_private_key_file,
                "listeners." + std::string{merovingian::net::listener_role_name(plan.role)} + ".tls_private_key_file");
            if (!context_result.ok())
            {
                error = "Listener " + std::string{merovingian::net::listener_role_name(plan.role)} +
                        " failed to configure TLS: " + context_result.error;
                return false;
            }
            tls_context = std::move(context_result.context);
        }

        auto const endpoint = parse_bind(plan.bind);
        if (!endpoint.ok)
        {
            error = "Listener " + std::string{merovingian::net::listener_role_name(plan.role)} + " has invalid bind '" +
                    plan.bind + "': " + endpoint.error;
            return false;
        }

        auto binding = ListenerBinding{};
        binding.role = plan.role;
        binding.tls_context = std::move(tls_context);
        auto const bind_result = binding.acceptor.bind(endpoint.host, endpoint.port);
        if (!bind_result.ok)
        {
            error = "Listener " + std::string{merovingian::net::listener_role_name(plan.role)} + " failed to bind " +
                    plan.bind + ": " + bind_result.error;
            return false;
        }

        LOG_INFO("Listening: " + std::string{merovingian::net::listener_role_name(plan.role)} +
                 " bound=" + endpoint.host + ":" + std::to_string(binding.acceptor.bound_port()) +
                 " tls=" + std::string{plan.tls ? "true" : "false"});
        bindings.push_back(std::move(binding));
    }
    return true;
}

[[nodiscard]] auto serve_until_shutdown(merovingian::homeserver::ClientServerRuntime& runtime,
                                        std::vector<ListenerBinding>& bindings,
                                        merovingian::net::ShutdownSignal& shutdown)
    -> std::optional<merovingian::homeserver::HttpServeStats>
{
    auto stats = merovingian::homeserver::HttpServeStats{};
    // #420: the audit sink's active-database pointer is thread_local (see
    // homeserver/LocalServices.cpp), installed by default only on the
    // thread that constructs HomeserverRuntime (main). HTTP handlers run on
    // these pool worker threads, where it would otherwise stay nullptr
    // forever and the audit sink would silently no-op, dropping e.g. every
    // registration_policy.denied row in production. Install it on every
    // worker thread in both pools before they start dequeuing work.
    auto const install_audit_sink_hook = [&runtime]() {
        merovingian::homeserver::install_local_audit_database(&runtime.homeserver.database);
    };
    // The main pool serves every request that is not a waiting /sync, on every
    // listener. Its size is server.http.request_threads (HTTP-1, ADR-0077).
    // No worker ever waits on a quiet connection: the dispatcher below holds
    // those, and hands a connection to the pool only once it is readable, at
    // most one per worker at a time and at most a quarter of the workers to
    // one client address. Connections waiting for a worker therefore wait in
    // the dispatcher (bounded by listeners.max_queued_connections); every item
    // in the pool's own queue holds one of the dispatcher's per-worker shares,
    // so the queue never exceeds one item per worker. That is its bound: a
    // small max_queued_connections must not make the pool refuse a connection
    // the dispatcher has already handed it.
    auto const request_threads = static_cast<std::size_t>(runtime.homeserver.config.server().http.request_threads);
    auto pool = merovingian::net::ThreadPool{request_threads, install_audit_sink_hook, request_threads};
    // Dedicated pool for /sync long-polls. Each waiting sync client occupies one
    // thread here rather than in the main pool, so regular requests (join, send,
    // login, federation) are always serviced without delay.
    auto const& sync_config = runtime.homeserver.config.server().http;
    auto const sync_threads = static_cast<std::size_t>(sync_config.sync_threads);
    auto const sync_queue_depth = static_cast<std::size_t>(sync_config.sync_max_in_flight);
    auto sync_pool = merovingian::net::ThreadPool{sync_threads, install_audit_sink_hook, sync_queue_depth};
    // Dedicated pool for remote media fetches (ADR-0121). A remote media
    // download or thumbnail that must fetch from the origin waits for that
    // server here, never on a main-pool worker. Its queue is as deep as the
    // admission budget, so an admitted fetch is never refused for queue space.
    auto const media_fetch_threads = static_cast<std::size_t>(sync_config.media_fetch_threads);
    auto const media_fetch_queue_depth =
        static_cast<std::size_t>(merovingian::homeserver::media_fetch_admission_caps(sync_config).global);
    auto media_fetch_pool =
        merovingian::net::ThreadPool{media_fetch_threads, install_audit_sink_hook, media_fetch_queue_depth};
    // One dispatcher for every listener, so the per-client worker share is
    // process-wide. Its thread starts here, after process hardening (ADR-0082).
    auto dispatcher = merovingian::homeserver::HttpConnectionDispatcher{
        runtime, stats, pool, &sync_pool, merovingian::homeserver::HttpServeTuning{}, &media_fetch_pool};
    if (!dispatcher.start())
    {
        LOG_CRITICAL("Connection dispatcher failed to start; refusing to serve");
        pool.request_stop();
        media_fetch_pool.request_stop();
        sync_pool.request_stop();
        return std::nullopt;
    }
    // Retries the federation PDUs this server could not yet place (R03,
    // ADR-0165). Its thread starts here, after process hardening (ADR-0082).
    // Declared after the pools and dispatcher so it stops, and clears the wake
    // hook request threads call, before they are torn down.
    auto deferred_pdu_retry = merovingian::homeserver::DeferredPduRetryJob{runtime.homeserver};
    if (!deferred_pdu_retry.start())
    {
        LOG_CRITICAL("Deferred federation PDU retry job failed to start; refusing to serve");
        dispatcher.request_stop();
        pool.request_stop();
        media_fetch_pool.request_stop();
        sync_pool.request_stop();
        return std::nullopt;
    }
    // The one thread that sends queued Application Service transactions (audit R01, ADR-0163): a
    // request only queues an event, so a slow or dead bridge never holds a request thread or the
    // runtime lock. Declared after the pools and the dispatcher so it is destroyed (stopped and
    // joined) before them, and it only ever touches `runtime`, which outlives this function. Its
    // thread starts here, after process hardening (ADR-0082), and only when an appservice is
    // registered.
    auto appservice_delivery_job = merovingian::homeserver::PeriodicJob{
        "appservice-delivery", [&runtime](merovingian::homeserver::StopFlag const& stop) {
            return merovingian::homeserver::drain_appservice_queues(runtime.homeserver, stop);
        }};
    if (!runtime.homeserver.appservices.empty())
    {
        if (!appservice_delivery_job.start())
        {
            LOG_CRITICAL("Appservice delivery thread failed to start; refusing to serve");
            dispatcher.request_stop();
            pool.request_stop();
            media_fetch_pool.request_stop();
            sync_pool.request_stop();
            return std::nullopt;
        }
        auto const guard = merovingian::homeserver::RuntimeLock{runtime.homeserver.mutex};
        runtime.homeserver.appservice_delivery_wake = [&appservice_delivery_job]() {
            appservice_delivery_job.wake();
        };
    }
    // Ends typing whose timeout has passed (audit R13, ADR-0199), so a client or remote server
    // that never sends typing:false cannot leave a user typing for good. It runs again at the
    // next pending expiry, at most every 5 s, and only ever touches `runtime`, which outlives
    // this function. Declared after the pools so it is stopped and joined before them.
    auto typing_expiry_job = merovingian::homeserver::PeriodicJob{
        "typing-expiry", [&runtime](merovingian::homeserver::StopFlag const&) {
            return merovingian::homeserver::expire_typing_notifications(runtime, std::chrono::steady_clock::now());
        }};
    if (!typing_expiry_job.start())
    {
        LOG_CRITICAL("Typing expiry thread failed to start; refusing to serve");
        dispatcher.request_stop();
        pool.request_stop();
        media_fetch_pool.request_stop();
        sync_pool.request_stop();
        return std::nullopt;
    }
    // Sends the delayed events (MSC4140, ADR-0825) that have fallen due: at most one send per run, in its own hold of
    // the runtime lock, and a run that left another event due waits `delayed_events_pace` (5 ms) with the lock free,
    // as the profile propagation job does (ADR-0353). It also ages out finalised rows. Otherwise it sleeps until the
    // earliest deadline (60 s at most, less the time the run took) and is woken when an earlier one is scheduled.
    // It only ever touches `runtime`, which outlives this function. Declared after the pools so it is stopped and
    // joined before them.
    auto delayed_events_job = merovingian::homeserver::PeriodicJob{
        "delayed-events", [&runtime](merovingian::homeserver::StopFlag const& stop) {
            return merovingian::homeserver::run_delayed_events_job(runtime, stop);
        }};
    if (!delayed_events_job.start())
    {
        LOG_CRITICAL("Delayed events thread failed to start; refusing to serve");
        dispatcher.request_stop();
        pool.request_stop();
        media_fetch_pool.request_stop();
        sync_pool.request_stop();
        return std::nullopt;
    }
    // Deletes expired sticky-event rows and orphaned delayed-event sticky durations (MSC4354, ADR-0854), every 60 s,
    // taking the runtime lock for one transaction. Readers ignore an expired row whether or not this has run. It only
    // ever touches `runtime`, which outlives this function. Declared after the pools so it is stopped and joined
    // before them.
    auto sticky_events_job = merovingian::homeserver::PeriodicJob{
        "sticky-events", [&runtime](merovingian::homeserver::StopFlag const&) {
            return merovingian::homeserver::prune_sticky_events(runtime.homeserver);
        }};
    if (!sticky_events_job.start())
    {
        LOG_CRITICAL("Sticky events thread failed to start; refusing to serve");
        dispatcher.request_stop();
        pool.request_stop();
        media_fetch_pool.request_stop();
        sync_pool.request_stop();
        return std::nullopt;
    }
    // Checks the MSC4195 delegated delayed leaves (ADR-0832): drops those that can no longer be acted on, asks LiveKit
    // with GetParticipant about at most `livekit_delegation_checks_per_run` due ones with the runtime lock free, and
    // restarts or sends their events. It sleeps at most 30 s and is woken when a delegation is stored or a webhook
    // brings a check forward. Stopping waits for at most the one LiveKit call in progress (10 s). Declared after the
    // pools so it is stopped and joined before them.
    auto livekit_delegations_job = merovingian::homeserver::PeriodicJob{
        "livekit-delegations", [&runtime](merovingian::homeserver::StopFlag const& stop) {
            return merovingian::homeserver::run_livekit_delegations(
                runtime, merovingian::homeserver::delayed_event_now_ms(runtime.homeserver), stop);
        }};
    if (!livekit_delegations_job.start())
    {
        LOG_CRITICAL("LiveKit delegations thread failed to start; refusing to serve");
        dispatcher.request_stop();
        pool.request_stop();
        media_fetch_pool.request_stop();
        sync_pool.request_stop();
        return std::nullopt;
    }
    // Sends a profile change to the rooms its request left (F-11, ADR-0353), taking the runtime lock
    // per room. It only ever touches `runtime`, which outlives this function. Declared after the
    // pools so it is stopped and joined before them.
    auto profile_propagation_job = merovingian::homeserver::PeriodicJob{
        "profile-propagation", [&runtime](merovingian::homeserver::StopFlag const&) {
            return merovingian::homeserver::propagate_queued_profile(runtime.homeserver);
        }};
    if (!profile_propagation_job.start())
    {
        LOG_CRITICAL("Profile propagation thread failed to start; refusing to serve");
        dispatcher.request_stop();
        pool.request_stop();
        media_fetch_pool.request_stop();
        sync_pool.request_stop();
        return std::nullopt;
    }
    // Ages out the to-device transaction records kept for idempotency (F-54, ADR-0381), once an hour (and
    // at start), taking the runtime lock for one pass. It only ever touches `runtime`, which outlives this
    // function. Declared after the pools so it is stopped and joined before them.
    auto client_txn_prune_job =
        merovingian::homeserver::PeriodicJob{"client-txn-prune", [&runtime](merovingian::homeserver::StopFlag const&) {
                                                 return merovingian::homeserver::prune_client_transactions(
                                                     runtime.homeserver, std::chrono::system_clock::now());
                                             }};
    if (!client_txn_prune_job.start())
    {
        LOG_CRITICAL("Client transaction prune thread failed to start; refusing to serve");
        dispatcher.request_stop();
        pool.request_stop();
        media_fetch_pool.request_stop();
        sync_pool.request_stop();
        return std::nullopt;
    }
    // Deletes the sessions and tokens that can no longer authenticate and the audit rows past
    // `security.audit_log_retention_days` (G7, ADR-0488, ADR-0489), in bounded batches, once an hour (and at
    // start). It takes the runtime lock one batch at a time and only ever touches `runtime`, which outlives
    // this function. Declared after the pools so it is stopped and joined before them.
    auto retention_sweep_job = merovingian::homeserver::PeriodicJob{
        "retention-sweep", [&runtime](merovingian::homeserver::StopFlag const& stop) {
            return merovingian::homeserver::run_retention_sweep(runtime.homeserver, std::chrono::system_clock::now(),
                                                                stop);
        }};
    if (!retention_sweep_job.start())
    {
        LOG_CRITICAL("Retention sweep thread failed to start; refusing to serve");
        dispatcher.request_stop();
        pool.request_stop();
        media_fetch_pool.request_stop();
        sync_pool.request_stop();
        return std::nullopt;
    }
    // Sets a user idle for five minutes to `unavailable` (CS API "Presence", "Idle timeout"; ADR-0492), every 30
    // seconds, taking the runtime lock for one pass. It only ever touches `runtime`, which outlives this function.
    // Declared after the pools so it is stopped and joined before them.
    auto presence_idle_job =
        merovingian::homeserver::PeriodicJob{"presence-idle", [&runtime](merovingian::homeserver::StopFlag const&) {
                                                 return merovingian::homeserver::run_presence_idle_sweep(runtime);
                                             }};
    if (!presence_idle_job.start())
    {
        LOG_CRITICAL("Presence idle thread failed to start; refusing to serve");
        dispatcher.request_stop();
        pool.request_stop();
        media_fetch_pool.request_stop();
        sync_pool.request_stop();
        return std::nullopt;
    }
    // Sends failed push notifications again with exponential backoff (R14, ADR-0206): delivery tasks
    // queue a failure in memory and this one thread retries it, never under the runtime lock across
    // the network call. Declared after the pools and the dispatcher so it stops, and clears the
    // retry queue's wake hook, before they are torn down. Its thread starts here, after process
    // hardening (ADR-0082).
    auto push_retry_job = merovingian::homeserver::PushRetryJob{runtime.homeserver};
    if (!push_retry_job.start())
    {
        LOG_CRITICAL("Push retry job failed to start; refusing to serve");
        dispatcher.request_stop();
        pool.request_stop();
        media_fetch_pool.request_stop();
        sync_pool.request_stop();
        return std::nullopt;
    }
    // Sends kind "email" pushers' notification emails (ADR-0219, ADR-0220): push delivery notes a
    // notification in memory and this one thread sends the delayed, throttled digests, never under
    // the runtime lock across the SMTP session. Started whether or not a relay is configured (it
    // sends nothing without one). Declared after the pools so it stops, and clears the queue's
    // wake hook, before they are torn down. Its thread starts here, after process hardening
    // (ADR-0082).
    auto email_push_job = merovingian::homeserver::EmailPushJob{runtime.homeserver};
    if (!email_push_job.start())
    {
        LOG_CRITICAL("Email push job failed to start; refusing to serve");
        dispatcher.request_stop();
        pool.request_stop();
        media_fetch_pool.request_stop();
        sync_pool.request_stop();
        return std::nullopt;
    }
    {
        auto const guard = merovingian::homeserver::RuntimeLock{runtime.homeserver.mutex};
        runtime.homeserver.typing_expiry_wake = [&typing_expiry_job]() {
            typing_expiry_job.wake();
        };
        runtime.homeserver.profile_propagation_wake = [&profile_propagation_job]() {
            profile_propagation_job.wake();
        };
        runtime.homeserver.delayed_events_wake = [&delayed_events_job]() {
            delayed_events_job.wake();
        };
        runtime.homeserver.livekit_delegations_wake = [&livekit_delegations_job]() {
            livekit_delegations_job.wake();
        };
    }
    auto threads = std::vector<std::thread>{};
    threads.reserve(bindings.size());

    for (auto& binding : bindings)
    {
        // Explicit init-capture binds `target` to bindings[i] directly rather
        // than to the per-iteration alias `binding`, which would dangle once
        // the loop advances.
        threads.emplace_back([&shutdown, &dispatcher, &target = binding]() {
            auto const mode = [&target] {
                switch (target.role)
                {
                case merovingian::net::ListenerRole::client:
                    return merovingian::homeserver::HttpDispatchMode::client_server;
                case merovingian::net::ListenerRole::admin:
                    return merovingian::homeserver::HttpDispatchMode::admin;
                case merovingian::net::ListenerRole::federation:
                    break;
                }
                return merovingian::homeserver::HttpDispatchMode::federation;
            }();
            if (target.tls_context.has_value())
            {
                merovingian::homeserver::serve_tls_http(*target.tls_context, target.acceptor, dispatcher, shutdown,
                                                        mode);
            }
            else
            {
                merovingian::homeserver::serve_http(target.acceptor, dispatcher, shutdown, mode);
            }
        });
    }

    // Block the main thread until shutdown fires. We do not poll a queue -
    // the signal handler writes to the self-pipe and any blocked poll(2) call
    // in the listener threads returns immediately.
    auto entry = pollfd{};
    entry.fd = shutdown.read_fd();
    entry.events = POLLIN;
    while (!shutdown.fired())
    {
        auto const poll_result = ::poll(&entry, 1U, -1);
        if (poll_result < 0 && errno != EINTR)
        {
            break;
        }
    }

    // Order matters: stop accepting, close every parked connection, then let
    // the workers finish the requests they hold (a finished kept-alive
    // connection is closed, not re-parked, once the dispatcher has stopped),
    // then drain the sync pool so in-flight waits end before the runtime is
    // torn down.
    for (auto& worker : threads)
    {
        if (worker.joinable())
        {
            worker.join();
        }
    }
    dispatcher.request_stop();
    pool.request_stop();
    // Take the wake hook away under the runtime lock (the only place it is called from), then
    // stop the delivery thread. A transaction it is sending ends within the outbound call's own
    // timeout; the rest stay queued in the database for the next start.
    {
        auto const guard = merovingian::homeserver::RuntimeLock{runtime.homeserver.mutex};
        runtime.homeserver.appservice_delivery_wake = nullptr;
    }
    appservice_delivery_job.stop();
    // Clears the retry queue's wake hook, then stops; a retry in progress ends within the gateway
    // client's own timeout. Retries still queued are dropped with the process (ADR-0206).
    push_retry_job.stop();
    // Clears the email queue's wake hook, then stops; an email in progress ends within the SMTP
    // timeouts. Emails still due are dropped with the process (ADR-0219).
    email_push_job.stop();
    {
        auto const guard = merovingian::homeserver::RuntimeLock{runtime.homeserver.mutex};
        runtime.homeserver.typing_expiry_wake = nullptr;
        runtime.homeserver.profile_propagation_wake = nullptr;
        runtime.homeserver.delayed_events_wake = nullptr;
        runtime.homeserver.livekit_delegations_wake = nullptr;
    }
    typing_expiry_job.stop();
    // The wake hook is cleared above; a send in progress ends first (it makes no network call). Events still
    // scheduled stay in the database and are sent by the next start (ADR-0825).
    delayed_events_job.stop();
    // Nothing wakes it; a sweep in progress ends first (one transaction, no network call).
    sticky_events_job.stop();
    // The wake hook is cleared above; a LiveKit call in progress ends first, under its own 10 s deadline. Delegations
    // are stored and checked again by the next start (ADR-0832).
    livekit_delegations_job.stop();
    // Rooms still queued are left for the user's next profile change (ADR-0353). One room's send ends
    // first; it makes no network call.
    profile_propagation_job.stop();
    // Clears its wake hook under the runtime lock, then stops; a retry in
    // progress ends within its own outbound deadlines and the PDU stays
    // retained in the database for the next start.
    deferred_pdu_retry.stop();
    // Queued media fetches answer 503 without fetching once the pool stops;
    // fetches already running end within their deadline.
    media_fetch_pool.request_stop();
    sync_pool.request_stop();

    return stats;
}

[[nodiscard]] auto resolve_worker_binary(merovingian::config::FederationWorkerConfig const& cfg) -> std::string
{
    if (!cfg.worker_binary.empty())
    {
        return cfg.worker_binary;
    }
    return MEROVINGIAN_LIBEXECDIR "/merovingian/merovingian-fed-worker";
}

[[nodiscard]] auto run_server(BootstrapConfigResult const& result, ParsedArgs const& args) -> int
{
    // Only a test executable may leave its process unhardened (ADR-0884); no
    // code in this binary turns the switch on. Refuse rather than serve if it
    // is ever on, so a future caller cannot slip it into the server.
    if (merovingian::homeserver::server_start_refused_for_unhardened_process())
    {
        return merovingian::bootstrap::to_int(merovingian::bootstrap::ExitCode::runtime_start_error);
    }

    // Apply the seccomp-bpf syscall allowlist before listeners bind. On non-Linux
    // or kernels without CONFIG_SECCOMP_FILTER this is a no-op; the self-check
    // probe below will then report `unknown` rather than `enabled`.
    std::ignore = merovingian::platform::apply_seccomp_filter();

#ifdef __linux__
    // Apply Linux runtime controls (core-dump policy, no_new_privs, capability
    // bounding) before the gate self-check so their probes report `enabled`.
    // Always applied: nothing read from the environment can skip them
    // (ADR-0884). start_client_server() also calls
    // apply_runtime_hardening_controls(); the double call is idempotent.
    std::ignore = merovingian::platform::apply_runtime_hardening_controls(
        merovingian::platform::default_linux_hardening_profile());
#endif

    // ADR-0082: the logger has started no thread so far (it writes synchronously
    // until told otherwise). Start its writers only now that the seccomp filter
    // and runtime controls are in place. If a writer cannot be created the
    // logger simply stays synchronous, which is safe.
    if (!merovingian::observability::SingleLog::instance().start_writers())
    {
        LOG_WARNING("Log writer threads could not be started; logging stays synchronous");
    }

    // Fail fast on explicitly disabled hardening controls (e.g. running as root)
    // before binding listeners. Controls that are still `unknown` because they
    // are applied later in the startup sequence are tolerated here; the final
    // self-check after all controls are applied requires every check to be
    // `enabled`.
    auto const early_hardening_check = merovingian::platform::run_startup_hardening_self_check();
    for (auto const& check : early_hardening_check.checks())
    {
        if (check.status == merovingian::platform::HardeningStatus::disabled)
        {
            LOG_CRITICAL("Startup refused: hardening self-check reports a disabled control: " + check.name + " (" +
                         check.note + ")");
            return merovingian::bootstrap::to_int(merovingian::bootstrap::ExitCode::runtime_start_error);
        }
    }

    auto runtime_result = merovingian::homeserver::start_client_server(result.parsed.config,
                                                                       {.debug_startup_enabled = args.debug_logging});
    if (!runtime_result.started)
    {
        LOG_CRITICAL("Runtime failed to start: " + runtime_result.reason);
        return merovingian::bootstrap::to_int(merovingian::bootstrap::ExitCode::runtime_start_error);
    }

    if (args.bootstrap_admin_localpart.has_value() && args.bootstrap_admin_password_file.has_value())
    {
        auto password = read_bootstrap_admin_password(*args.bootstrap_admin_password_file);
        if (!password.has_value())
        {
            LOG_CRITICAL("Bootstrap admin password requires a nonempty service-owned mode-0400 regular file of at most "
                         "4096 bytes");
            return merovingian::bootstrap::to_int(merovingian::bootstrap::ExitCode::runtime_start_error);
        }

        auto const bytes = password->bytes();
        auto admin = merovingian::homeserver::bootstrap_admin_user(
            runtime_result.runtime.homeserver, *args.bootstrap_admin_localpart,
            std::string_view{reinterpret_cast<char const*>(bytes.data()), bytes.size()});
        password.reset(); // Wipe before logging or handling bootstrap failure.
        if (!admin.ok)
        {
            LOG_CRITICAL("Bootstrap admin creation failed: " + admin.reason);
            return merovingian::bootstrap::to_int(merovingian::bootstrap::ExitCode::runtime_start_error);
        }
        LOG_INFO("Bootstrap admin user created: " + admin.value);
    }

    // G3 (ADR-0887): enrolment is an offline operator step. The URI holds the secret, so it goes only to the new
    // owner-only file, never to the log; the server exits without binding a listener.
    if (args.enrol_admin_totp_localpart.has_value() && args.admin_totp_uri_file.has_value())
    {
        auto uri_file = create_new_owner_only_file(*args.admin_totp_uri_file);
        if (!uri_file.valid())
        {
            LOG_CRITICAL("Administrator TOTP enrolment refused: --admin-totp-uri-file must name a new file, not one "
                         "that exists or a symbolic link. Nothing was changed.");
            return merovingian::bootstrap::to_int(merovingian::bootstrap::ExitCode::runtime_start_error);
        }
        // The URI is written, synced and closed before the secret is committed, so a failed write changes nothing.
        auto delivered = false;
        auto const enrolled = merovingian::homeserver::enrol_admin_totp(
            runtime_result.runtime.homeserver, *args.enrol_admin_totp_localpart,
            [&uri_file, &args, &delivered](std::string_view uri) {
                // One buffer reserved to its full size, wiped with secure_zero: no copy of the secret is freed
                // unwiped, and the compiler cannot drop the wipe as a dead store.
                auto line = std::string{};
                line.reserve(uri.size() + 1U);
                line.append(uri).push_back('\n');
                delivered = write_and_close_new_file(std::move(uri_file), *args.admin_totp_uri_file, line);
                merovingian::core::secure_zero(line);
                return delivered;
            });
        if (!enrolled.ok)
        {
            // The path is removed only while the file is ours: still open (refused before delivery), or written for a
            // secret the commit then refused. A failed write already removed it.
            auto const ours = uri_file.valid() || delivered;
            uri_file.reset();
            if (ours)
            {
                std::ignore = ::unlink(args.admin_totp_uri_file->c_str());
            }
            LOG_CRITICAL("Administrator TOTP enrolment failed, and nothing was changed: " + enrolled.reason);
            return merovingian::bootstrap::to_int(merovingian::bootstrap::ExitCode::runtime_start_error);
        }
        LOG_INFO("Administrator TOTP enrolled for " + *args.enrol_admin_totp_localpart + "; otpauth URI written to " +
                 *args.admin_totp_uri_file);
        return merovingian::bootstrap::to_int(merovingian::bootstrap::ExitCode::success);
    }

    auto const plans = merovingian::net::make_runtime_listeners(result.parsed.config);
    auto bindings = std::vector<ListenerBinding>{};
    auto bind_error = std::string{};
    if (!open_listeners(plans, bindings, bind_error))
    {
        LOG_CRITICAL("Listener setup failed: " + bind_error);
        return merovingian::bootstrap::to_int(merovingian::bootstrap::ExitCode::listener_error);
    }

    auto shutdown = merovingian::net::ShutdownSignal{};
    if (!shutdown.valid() || !merovingian::net::install_shutdown_signal_handlers(shutdown))
    {
        LOG_CRITICAL("Failed to install shutdown signal handlers");
        return merovingian::bootstrap::to_int(merovingian::bootstrap::ExitCode::listener_error);
    }

    LOG_INFO("Listeners active; awaiting traffic. Send SIGINT or SIGTERM to stop.");
    auto runtime = std::move(runtime_result.runtime);
    // Once per start-up: delayed-event rows hydration refused to read exactly are left in the database and never
    // sent (ADR-0825). The count only; never a row's content, state key or any other column.
    if (auto const skipped = runtime.homeserver.database.persistent_store.delayed_event_rows_skipped_at_load;
        skipped != 0U)
    {
        LOG_WARNING("delayed_events.rows_skipped_at_load: " + std::to_string(skipped) +
                    " delayed event rows were not read and stay in the database");
    }
    // Likewise for LiveKit delegation rows (ADR-0832): the count only, never a row's columns.
    if (auto const skipped = runtime.homeserver.database.persistent_store.livekit_delegation_rows_skipped_at_load;
        skipped != 0U)
    {
        LOG_WARNING("livekit_delegations.rows_skipped_at_load: " + std::to_string(skipped) +
                    " LiveKit delegation rows were not read and stay in the database");
    }
    // Likewise for sticky event rows and delayed-event sticky durations (ADR-0854): the count only, never a row's
    // columns.
    if (auto const skipped = runtime.homeserver.database.persistent_store.sticky_event_rows_skipped_at_load;
        skipped != 0U)
    {
        LOG_WARNING("sticky_events.rows_skipped_at_load: " + std::to_string(skipped) +
                    " sticky event rows were not read and stay in the database");
    }
    // Likewise for registration token rows (ADR-0886): the count only, never a token ID, hash or other column. A row
    // that is not read registers nothing.
    if (auto const skipped = runtime.homeserver.database.persistent_store.registration_token_rows_skipped_at_load;
        skipped != 0U)
    {
        LOG_WARNING("registration_tokens.rows_skipped_at_load: " + std::to_string(skipped) +
                    " registration token rows were not read, stay in the database and register nothing");
    }
    // G3 (ADR-0887): an administrator whose TOTP row was not read cannot step up until enrolled again.
    if (auto const skipped = runtime.homeserver.database.persistent_store.admin_totp_rows_skipped_at_load;
        skipped != 0U)
    {
        LOG_WARNING("admin_totp_secrets.rows_skipped_at_load: " + std::to_string(skipped) +
                    " administrator TOTP rows were not read and stay in the database");
    }
    // Wire federation callbacks and start the outbound dispatch worker now that
    // the runtime is in its final stable location (no further moves). Doing this
    // eagerly means thread-creation failure surfaces at startup with a clear log
    // entry rather than being silently swallowed inside a thread-pool worker when
    // the first join request triggers the lazy init path.
    merovingian::homeserver::wire_federation_callbacks(runtime.homeserver);

    auto const& fw_cfg = runtime.homeserver.config.federation_worker();
    if (runtime.homeserver.config.security().federation.enabled)
    {
        auto const worker_binary = resolve_worker_binary(fw_cfg);
        try
        {
            runtime.homeserver.federation_proxy = std::make_unique<merovingian::homeserver::FederationProxy>(
                fw_cfg, runtime.homeserver, worker_binary, result.config_path);
            LOG_INFO("Federation worker proxy active: binary=" + worker_binary);
        }
        catch (std::exception const& ex)
        {
            // Fatal on purpose, not a degrade to 503: this configuration can never work (ADR-0377).
            LOG_CRITICAL("Federation worker failed to start: " + std::string{ex.what()});
            return merovingian::bootstrap::to_int(merovingian::bootstrap::ExitCode::runtime_start_error);
        }
    }

#ifdef __FreeBSD__
    // Enter FreeBSD Capsicum capability mode now that all resources are open:
    // TCP listeners are bound, TLS certs are loaded, the federation worker is
    // spawned (posix_spawn uses a file path — it must run before cap_enter),
    // and the database connections are open, the readers main serves the
    // workers' stores through included (ADR-0739). After cap_enter the global filesystem
    // namespace is forbidden; opening files by path will return ECAPMODE.
    //
    // Pre-open the thumbnail worker binary so the child can call fexecve(3)
    // instead of execv(3) after fork() in capability mode.
    if (!runtime.homeserver.media_repository.config.thumbnail_worker_path.empty())
    {
        auto const thumb_fd = ::open(runtime.homeserver.media_repository.config.thumbnail_worker_path.c_str(),
                                     O_RDONLY | O_EXEC | O_CLOEXEC); // NOLINT
        if (thumb_fd >= 0)
        {
            runtime.homeserver.media_repository.config.thumbnail_worker_fd = thumb_fd;
        }
        else
        {
            LOG_WARNING("FreeBSD: failed to pre-open thumbnail worker binary; thumbnails may fail in capability mode");
        }
    }

    auto const capsicum_result = merovingian::platform::apply_freebsd_capsicum_capability_mode();
    if (capsicum_result.accepted)
    {
        LOG_INFO("FreeBSD Capsicum capability mode entered — filesystem global namespace is now forbidden");
    }
    else
    {
        LOG_WARNING("FreeBSD Capsicum capability mode entry failed: " + capsicum_result.reason);
    }
#endif // __FreeBSD__

    // Every hardening control must now be confirmed enabled. The server refuses to
    // start if any check is still unknown or disabled.
    runtime.homeserver.hardening = merovingian::platform::run_startup_hardening_self_check();
    log_hardening_summary(runtime.homeserver.hardening);
    if (!runtime.homeserver.hardening.is_ready())
    {
        LOG_CRITICAL("Startup refused: hardening self-check reports a non-enabled control");
        return merovingian::bootstrap::to_int(merovingian::bootstrap::ExitCode::runtime_start_error);
    }

    auto const served = serve_until_shutdown(runtime, bindings, shutdown);
    if (!served.has_value())
    {
        merovingian::net::uninstall_shutdown_signal_handlers();
        return merovingian::bootstrap::to_int(merovingian::bootstrap::ExitCode::runtime_start_error);
    }
    auto const& stats = *served;

    merovingian::net::uninstall_shutdown_signal_handlers();
    LOG_INFO("Server stopped. accepted=" + std::to_string(stats.accepted_connections) + " completed=" +
             std::to_string(stats.completed_requests) + " rejected=" + std::to_string(stats.rejected_requests));
    return merovingian::bootstrap::to_int(merovingian::bootstrap::ExitCode::success);
}

} // namespace

auto main(int argc, char const* const* argv) -> int
{
    std::ignore = ::umask(0077);
    // HTTP-5: SIGPIPE must be ignored before any thread exists. OpenSSL's socket
    // BIO writes without MSG_NOSIGNAL, so with the default disposition one TLS
    // client that resets its connection kills the server. Fail closed.
    if (auto const sigpipe = merovingian::platform::ignore_sigpipe(); !sigpipe.accepted)
    {
        std::cerr << "merovingian-server: " << sigpipe.reason << '\n';
        return merovingian::bootstrap::to_int(merovingian::bootstrap::ExitCode::runtime_start_error);
    }

    merovingian::platform::fix_allocator_thresholds();

    if (is_help_request(argc, argv))
    {
        print_help();
        return merovingian::bootstrap::to_int(merovingian::bootstrap::ExitCode::success);
    }

    if (is_version_request(argc, argv))
    {
        print_version();
        return merovingian::bootstrap::to_int(merovingian::bootstrap::ExitCode::success);
    }

    if (is_check_config_request(argc, argv))
    {
        return check_config_file(argv[2]);
    }

    if (is_plan_config_reload_request(argc, argv))
    {
        return plan_config_reload(argv[2], argv[3]);
    }

    auto const args = parse_args(argc, argv);
    if (args.error.has_value())
    {
        auto const result = usage_error(*args.error);
        log_config_findings(result);
        return merovingian::bootstrap::to_int(result.failure_code);
    }

    configure_logging(args);
    LOG_INFO("Starting merovingian-server " + std::string{version});

    auto const result = build_config_from_positional(args.positional);
    if (!result.parsed.findings.empty())
    {
        log_config_findings(result);
        return merovingian::bootstrap::to_int(result.failure_code);
    }

    log_startup_summary(result);

    if (args.after_restore)
    {
        // ADR-0592: a restored database cannot tell which sync tokens were issued after its backup was taken.
        // A fresh epoch makes every older token an initial sync, so no to-device row is purged as acknowledged.
        if (!merovingian::homeserver::begin_stream_token_epoch_after_restore(result.parsed.config))
        {
            LOG_ERROR("No fresh sync token epoch was started: do not start the server on the restored database "
                      "until --after-restore succeeds");
            return merovingian::bootstrap::to_int(merovingian::bootstrap::ExitCode::runtime_start_error);
        }
        LOG_INFO("Started a fresh sync token epoch: every sync token issued before the restore is now foreign");
        return merovingian::bootstrap::to_int(merovingian::bootstrap::ExitCode::success);
    }

    if (args.dry_run)
    {
        LOG_INFO("Dry run requested; skipping listener bind");
        auto const dry_run_hardening = merovingian::platform::run_startup_hardening_self_check();
        log_hardening_summary(dry_run_hardening);
        return merovingian::bootstrap::to_int(merovingian::bootstrap::ExitCode::success);
    }

    return run_server(result, args);
}
